//! Minimal PostgreSQL frontend over WASI sockets: startup, auth (trust, cleartext, MD5,
//! SCRAM-SHA-256) and the simple-query protocol. Message framing, parsing and SCRAM are
//! delegated to `postgres-protocol`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use postgres_protocol::authentication::md5_hash;
use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use postgres_protocol::message::backend::{ErrorResponseBody, Message};
use postgres_protocol::message::frontend;

pub struct Conn {
    s: TcpStream,
    rbuf: BytesMut,
}

/// Rows affected per statement (from CommandComplete tags) and the first column of any rows.
#[derive(Default, Debug)]
pub struct QueryResult {
    pub tags: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

const MAX_MSG: usize = 64 << 20;

fn ioe(ctx: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{ctx}: {e}")
}

fn error_text(body: &ErrorResponseBody) -> String {
    // Prefer S(everity) + M(essage) + D(etail).
    let (mut sev, mut m, mut detail) = (String::new(), String::new(), String::new());
    let mut it = body.fields();
    while let Ok(Some(f)) = it.next() {
        let val = String::from_utf8_lossy(f.value_bytes()).into_owned();
        match f.type_() {
            b'S' => sev = val,
            b'M' => m = val,
            b'D' => detail = val,
            _ => {}
        }
    }
    if detail.is_empty() { format!("{sev}: {m}") } else { format!("{sev}: {m} ({detail})") }
}

impl Conn {
    pub fn connect(addr: SocketAddr, user: &str, password: &str, db: &str, timeout: Duration) -> Result<Self, String> {
        let s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        let _ = s.set_nodelay(true);
        let mut c = Conn { s, rbuf: BytesMut::new() };
        let mut buf = BytesMut::new();
        frontend::startup_message(
            [("user", user), ("database", db), ("application_name", "warren-pg-querylog"), ("client_encoding", "UTF8")],
            &mut buf,
        )
        .map_err(ioe("startup"))?;
        c.send(&buf)?;
        c.auth(user, password)?;
        // Wait for ReadyForQuery.
        loop {
            match c.read()? {
                Message::ReadyForQuery(_) => return Ok(c),
                Message::ErrorResponse(e) => return Err(error_text(&e)),
                _ => {}
            }
        }
    }

    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        self.s.write_all(b).map_err(ioe("write"))
    }

    fn read(&mut self) -> Result<Message, String> {
        loop {
            // Guard against absurd lengths before buffering them.
            if self.rbuf.len() >= 5 {
                let len = u32::from_be_bytes([self.rbuf[1], self.rbuf[2], self.rbuf[3], self.rbuf[4]]) as usize;
                if !(4..=MAX_MSG).contains(&len) {
                    return Err(format!("bad message length {len}"));
                }
            }
            if let Some(m) = Message::parse(&mut self.rbuf).map_err(ioe("read"))? {
                return Ok(m);
            }
            let mut tmp = [0u8; 8192];
            let n = self.s.read(&mut tmp).map_err(ioe("read"))?;
            if n == 0 {
                return Err("read: connection closed".into());
            }
            self.rbuf.extend_from_slice(&tmp[..n]);
        }
    }

    fn auth(&mut self, user: &str, password: &str) -> Result<(), String> {
        let mut buf = BytesMut::new();
        loop {
            buf.clear();
            match self.read()? {
                Message::ErrorResponse(e) => return Err(error_text(&e)),
                Message::AuthenticationOk => return Ok(()),
                Message::AuthenticationCleartextPassword => {
                    frontend::password_message(password.as_bytes(), &mut buf).map_err(ioe("password"))?;
                    self.send(&buf)?;
                }
                Message::AuthenticationMd5Password(b) => {
                    let h = md5_hash(user.as_bytes(), password.as_bytes(), b.salt());
                    frontend::password_message(h.as_bytes(), &mut buf).map_err(ioe("password"))?;
                    self.send(&buf)?;
                }
                Message::AuthenticationSasl(b) => {
                    let mut mechs = b.mechanisms();
                    let mut ok = false;
                    while let Some(m) = mechs.next().map_err(ioe("sasl"))? {
                        ok |= m == SCRAM_SHA_256;
                    }
                    if !ok {
                        return Err("server does not offer SCRAM-SHA-256".into());
                    }
                    return self.scram(password);
                }
                Message::AuthenticationKerberosV5 => return Err("unsupported auth method 2".into()),
                Message::AuthenticationScmCredential => return Err("unsupported auth method 6".into()),
                Message::AuthenticationGss => return Err("unsupported auth method 7".into()),
                Message::AuthenticationSspi => return Err("unsupported auth method 9".into()),
                _ => return Err("unexpected message during auth".into()),
            }
        }
    }

    fn scram(&mut self, password: &str) -> Result<(), String> {
        let mut scram = ScramSha256::new(password.as_bytes(), ChannelBinding::unsupported());
        let mut buf = BytesMut::new();
        frontend::sasl_initial_response(SCRAM_SHA_256, scram.message(), &mut buf).map_err(ioe("sasl"))?;
        self.send(&buf)?;

        match self.read()? {
            Message::ErrorResponse(e) => return Err(error_text(&e)),
            Message::AuthenticationSaslContinue(b) => {
                scram.update(b.data()).map_err(|e| format!("invalid SCRAM server-first message: {e}"))?
            }
            _ => return Err("expected SASLContinue".into()),
        }
        buf.clear();
        frontend::sasl_response(scram.message(), &mut buf).map_err(ioe("sasl"))?;
        self.send(&buf)?;

        match self.read()? {
            Message::ErrorResponse(e) => return Err(error_text(&e)),
            Message::AuthenticationSaslFinal(b) => {
                scram.finish(b.data()).map_err(|_| "SCRAM server signature mismatch".to_string())?
            }
            _ => return Err("SCRAM server signature mismatch".into()),
        }
        match self.read()? {
            Message::ErrorResponse(e) => Err(error_text(&e)),
            Message::AuthenticationOk => Ok(()),
            _ => Err("expected AuthenticationOk".into()),
        }
    }

    /// Run one or more `;`-separated statements via the simple-query protocol. Only for
    /// static SQL (DDL, fixed statements): never interpolate user input into `sql`.
    pub fn query(&mut self, sql: &str) -> Result<QueryResult, String> {
        let mut buf = BytesMut::new();
        frontend::query(sql, &mut buf).map_err(ioe("query"))?;
        self.send(&buf)?;
        self.collect()
    }

    /// One statement via the extended protocol with text-format parameters (`$1`, `$2`, ...;
    /// cast them in SQL, e.g. `$1::inet`). `None` binds SQL NULL. Results are text format.
    pub fn query_params(&mut self, sql: &str, params: &[Option<String>]) -> Result<QueryResult, String> {
        if params.len() > i16::MAX as usize {
            return Err("too many parameters".into());
        }
        let mut buf = BytesMut::new();
        frontend::parse("", sql, std::iter::empty(), &mut buf).map_err(ioe("parse"))?;
        frontend::bind(
            "",
            "",
            std::iter::once(0i16),
            params.iter(),
            |p, b| match p {
                Some(v) => {
                    b.extend_from_slice(v.replace('\0', "").as_bytes());
                    Ok(postgres_protocol::IsNull::No)
                }
                None => Ok(postgres_protocol::IsNull::Yes),
            },
            std::iter::once(0i16),
            &mut buf,
        )
        .map_err(|e| match e {
            frontend::BindError::Conversion(e) => format!("bind: {e}"),
            frontend::BindError::Serialization(e) => format!("bind: {e}"),
        })?;
        frontend::execute("", 0, &mut buf).map_err(ioe("execute"))?;
        frontend::sync(&mut buf);
        self.send(&buf)?;
        self.collect()
    }

    fn collect(&mut self) -> Result<QueryResult, String> {
        let mut out = QueryResult::default();
        let mut err = None;
        loop {
            match self.read()? {
                Message::CommandComplete(c) => out.tags.push(String::from_utf8_lossy(c.tag().map(str::as_bytes).unwrap_or(b"")).into_owned()),
                Message::DataRow(d) => {
                    let data = d.buffer();
                    let row = d
                        .ranges()
                        .map(|r| Ok(r.map(|r| String::from_utf8_lossy(&data[r]).into_owned())))
                        .collect::<Vec<_>>()
                        .map_err(ioe("data row"))?;
                    out.rows.push(row);
                }
                Message::ErrorResponse(e) => err = Some(error_text(&e)),
                Message::ReadyForQuery(_) => return err.map_or(Ok(out), Err),
                _ => {}
            }
        }
    }
}
