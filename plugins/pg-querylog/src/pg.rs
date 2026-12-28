//! Minimal PostgreSQL frontend over WASI sockets or host-managed TLS (`warren:plugin/tls`):
//! startup, auth (trust, cleartext, MD5, SCRAM-SHA-256) and the simple/extended query protocol.
//! Message framing, parsing and SCRAM are delegated to `postgres-protocol`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::time::Duration;

use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use postgres_protocol::authentication::md5_hash;
use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use postgres_protocol::message::backend::{ErrorResponseBody, Message};
use postgres_protocol::message::frontend;
use serde::Deserialize;
use warren_plugin_sdk::tls;

/// PostgreSQL TLS mode (`SSLRequest` negotiation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SslMode {
    /// Plain TCP (`wasi:sockets`).
    #[default]
    Disable,
    /// Try TLS (`SSLRequest`, no cert verification); fall back to plain TCP on `server_no_ssl`.
    Prefer,
    /// Require TLS (`SSLRequest`); encrypted transport without cert verification (unless pinned via `capabilities.tls_pins`).
    Require,
    /// Require TLS and verify the WebPKI CA chain (or `capabilities.tls_pins`), without hostname check.
    VerifyCa,
    /// Require TLS and verify both the WebPKI CA chain and hostname/SNI (or `capabilities.tls_pins`).
    VerifyFull,
}

impl SslMode {
    /// Corresponding `warren:plugin/tls.connect` `verify` mode, or `None` for `Disable`.
    pub fn verify_mode(self) -> Option<&'static str> {
        match self {
            SslMode::Disable => None,
            SslMode::Prefer | SslMode::Require => Some("none"),
            SslMode::VerifyCa => Some("ca"),
            SslMode::VerifyFull => Some("full"),
        }
    }
}

impl FromStr for SslMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "disable" => Ok(SslMode::Disable),
            "prefer" => Ok(SslMode::Prefer),
            "require" => Ok(SslMode::Require),
            "verify-ca" => Ok(SslMode::VerifyCa),
            "verify-full" => Ok(SslMode::VerifyFull),
            other => Err(format!(
                "invalid sslmode {other:?} (expected disable, prefer, require, verify-ca, or verify-full)"
            )),
        }
    }
}

type PlainTcp = TcpStream;

const TLS_WRITE_CHUNK: usize = 256 * 1024;

enum Transport {
    Plain(PlainTcp),
    Tls(u32),
}

impl Transport {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        match self {
            Transport::Plain(s) => s.read(buf).map_err(ioe("read")),
            Transport::Tls(h) => {
                if *h == 0 {
                    return Err("read: tls connection closed".into());
                }
                let max = buf.len().min(u32::MAX as usize) as u32;
                let chunk = tls::read(*h, max).map_err(|e| format!("read: {e}"))?;
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                Ok(n)
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            if n == 0 {
                return Err("read: connection closed".into());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<(), String> {
        match self {
            Transport::Plain(s) => s.write_all(buf).map_err(ioe("write")),
            Transport::Tls(h) => {
                if *h == 0 {
                    return Err("write: tls connection closed".into());
                }
                while !buf.is_empty() {
                    let (head, tail) = buf.split_at(buf.len().min(TLS_WRITE_CHUNK));
                    tls::write(*h, head).map_err(|e| format!("write: {e}"))?;
                    buf = tail;
                }
                Ok(())
            }
        }
    }

    fn close(&mut self) {
        if let Transport::Tls(h) = self
            && *h != 0
        {
            tls::close(*h);
            *h = 0;
        }
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.close();
    }
}

fn connect_plain(host: &str, port: u16, timeout: Duration) -> Result<Transport, String> {
    // Resolve on every (re)connect so a database container that comes back with a
    // new IP is followed (IP literals skip the host call).
    let addrs = warren_plugin_sdk::resolve_addrs(host, port)?;
    let mut last = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                return Ok(Transport::Plain(s));
            }
            Err(e) => last = format!("connect {addr}: {e}"),
        }
    }
    Err(last)
}

pub struct Conn {
    s: Transport,
    rbuf: BytesMut,
    broken: bool,
    retryable: bool,
    reply_uncertain: bool,
    idle_completions: u64,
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

fn error_text(body: &ErrorResponseBody) -> (String, bool) {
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
    let fatal = sev.eq_ignore_ascii_case("FATAL") || sev.eq_ignore_ascii_case("PANIC");
    let text = if detail.is_empty() { format!("{sev}: {m}") } else { format!("{sev}: {m} ({detail})") };
    (text, fatal)
}

impl Conn {
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    pub fn is_retryable(&self) -> bool {
        self.retryable
    }

    pub fn reply_uncertain(&self) -> bool {
        self.reply_uncertain
    }

    pub fn idle_completions(&self) -> u64 {
        self.idle_completions
    }

    fn fail<T>(&mut self, retryable: bool, err: String) -> Result<T, String> {
        self.broken = true;
        self.retryable |= retryable;
        Err(err)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        host: &str,
        port: u16,
        user: &str,
        password: &str,
        db: &str,
        timeout: Duration,
        sslmode: SslMode,
        ssl_sni: Option<&str>,
    ) -> Result<Self, String> {
        let s = match sslmode {
            SslMode::Disable => connect_plain(host, port, timeout)?,
            SslMode::Prefer => {
                let verify = sslmode.verify_mode().expect("prefer has verify mode");
                match tls::connect(host, port, ssl_sni, verify, true) {
                    Ok(h) => Transport::Tls(h),
                    Err(e) if e == "server_no_ssl" => connect_plain(host, port, timeout)?,
                    Err(e) => return Err(format!("tls connect {host}:{port}: {e}")),
                }
            }
            SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull => {
                let verify = sslmode.verify_mode().expect("tls mode has verify mode");
                let h = tls::connect(host, port, ssl_sni, verify, true)
                    .map_err(|e| format!("tls connect {host}:{port}: {e}"))?;
                Transport::Tls(h)
            }
        };
        let mut c = Conn {
            s, rbuf: BytesMut::new(), broken: false, retryable: false,
            reply_uncertain: false, idle_completions: 0,
        };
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
                Message::ReadyForQuery(_) => {
                    c.reply_uncertain = false;
                    return Ok(c);
                }
                Message::ErrorResponse(e) => return Err(error_text(&e).0),
                _ => {}
            }
        }
    }

    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        // A disconnect before a definitive response can leave the outcome
        // unknown even when the client sees a write error.
        self.reply_uncertain = true;
        if let Err(e) = self.s.write_all(b) {
            return self.fail(true, e);
        }
        Ok(())
    }

    fn read(&mut self) -> Result<Message, String> {
        loop {
            // Guard against absurd lengths before buffering them.
            if self.rbuf.len() >= 5 {
                let len = u32::from_be_bytes([self.rbuf[1], self.rbuf[2], self.rbuf[3], self.rbuf[4]]) as usize;
                if !(4..=MAX_MSG).contains(&len) {
                    return self.fail(true, format!("bad message length {len}"));
                }
            }
            match Message::parse(&mut self.rbuf).map_err(ioe("read")) {
                Ok(Some(m)) => return Ok(m),
                Ok(None) => {}
                Err(e) => return self.fail(true, e),
            }
            let mut tmp = [0u8; 8192];
            let n = match self.s.read(&mut tmp) {
                Ok(n) => n,
                Err(e) => return self.fail(true, e),
            };
            if n == 0 {
                return self.fail(true, "read: connection closed".into());
            }
            self.rbuf.extend_from_slice(&tmp[..n]);
        }
    }

    fn auth(&mut self, user: &str, password: &str) -> Result<(), String> {
        let mut buf = BytesMut::new();
        loop {
            buf.clear();
            match self.read()? {
                Message::ErrorResponse(e) => return Err(error_text(&e).0),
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
            Message::ErrorResponse(e) => return Err(error_text(&e).0),
            Message::AuthenticationSaslContinue(b) => {
                scram.update(b.data()).map_err(|e| format!("invalid SCRAM server-first message: {e}"))?
            }
            _ => return Err("expected SASLContinue".into()),
        }
        buf.clear();
        frontend::sasl_response(scram.message(), &mut buf).map_err(ioe("sasl"))?;
        self.send(&buf)?;

        match self.read()? {
            Message::ErrorResponse(e) => return Err(error_text(&e).0),
            Message::AuthenticationSaslFinal(b) => {
                scram.finish(b.data()).map_err(|_| "SCRAM server signature mismatch".to_string())?
            }
            _ => return Err("SCRAM server signature mismatch".into()),
        }
        match self.read()? {
            Message::ErrorResponse(e) => Err(error_text(&e).0),
            Message::AuthenticationOk => Ok(()),
            _ => Err("expected AuthenticationOk".into()),
        }
    }

    /// Run one or more `;`-separated statements via the simple-query protocol. Only for
    /// static SQL (DDL, fixed statements): never interpolate user input into `sql`.
    pub fn query(&mut self, sql: &str) -> Result<QueryResult, String> {
        let mut buf = BytesMut::new();
        if let Err(e) = frontend::query(sql, &mut buf).map_err(ioe("query")) {
            return self.fail(false, e);
        }
        self.send(&buf)?;
        self.collect()
    }

    /// One statement via the extended protocol with text-format parameters (`$1`, `$2`, ...;
    /// cast them in SQL, e.g. `$1::inet`). `None` binds SQL NULL. Results are text format.
    pub fn query_params(&mut self, sql: &str, params: &[Option<String>]) -> Result<QueryResult, String> {
        if params.len() > i16::MAX as usize {
            return self.fail(false, "too many parameters".into());
        }
        let mut buf = BytesMut::new();
        if let Err(e) = frontend::parse("", sql, std::iter::empty(), &mut buf).map_err(ioe("parse")) {
            return self.fail(false, e);
        }
        let bind_res = frontend::bind(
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
        });
        if let Err(e) = bind_res {
            return self.fail(false, e);
        }
        if let Err(e) = frontend::execute("", 0, &mut buf).map_err(ioe("execute")) {
            return self.fail(false, e);
        }
        frontend::sync(&mut buf);
        self.send(&buf)?;
        self.collect()
    }

    fn collect(&mut self) -> Result<QueryResult, String> {
        let mut out = QueryResult::default();
        let mut err: Option<(String, bool)> = None;
        loop {
            match self.read()? {
                Message::CommandComplete(c) => out.tags.push(String::from_utf8_lossy(c.tag().map(str::as_bytes).unwrap_or(b"")).into_owned()),
                Message::DataRow(d) => {
                    let data = d.buffer();
                    let row = match d
                        .ranges()
                        .map(|r| Ok(r.map(|r| String::from_utf8_lossy(&data[r]).into_owned())))
                        .collect::<Vec<_>>()
                        .map_err(ioe("data row"))
                    {
                        Ok(r) => r,
                        // Returning before ReadyForQuery leaves unread frames on the stream.
                        Err(e) => return self.fail(true, e),
                    };
                    out.rows.push(row);
                }
                Message::ErrorResponse(e) => {
                    self.reply_uncertain = false;
                    err = Some(error_text(&e));
                }
                Message::ReadyForQuery(ready) => {
                    self.reply_uncertain = false;
                    // I = idle outside a transaction. Statements inside a mixed
                    // batch are not commits until COMMIT returns to idle.
                    if err.is_none() && ready.status() == b'I' {
                        self.idle_completions += 1;
                    }
                    return match err {
                        None => Ok(out),
                        Some((msg, fatal)) => self.fail(fatal, msg),
                    };
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn sslmode_parse_and_verify_mapping() {
        let cases = [
            ("disable", SslMode::Disable, None),
            ("prefer", SslMode::Prefer, Some("none")),
            ("require", SslMode::Require, Some("none")),
            ("verify-ca", SslMode::VerifyCa, Some("ca")),
            ("verify-full", SslMode::VerifyFull, Some("full")),
        ];
        for (raw, want, verify) in cases {
            assert_eq!(raw.parse::<SslMode>().unwrap(), want);
            let de: SslMode = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
            assert_eq!(de, want);
            assert_eq!(want.verify_mode(), verify);
        }
        assert_eq!(SslMode::default(), SslMode::Disable);
        assert!("allow".parse::<SslMode>().is_err());
        assert!("invalid".parse::<SslMode>().is_err());
        assert!(serde_json::from_str::<SslMode>("\"verify_full\"").is_err());
    }

    #[test]
    fn transport_plain_roundtrip_and_tls_close_idempotent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world").unwrap();
        });
        let tcp = TcpStream::connect(addr).unwrap();
        let mut t = Transport::Plain(tcp);
        t.write_all(b"hello").unwrap();
        let mut out = [0u8; 5];
        t.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"world");
        t.close();
        srv.join().unwrap();

        let mut tls_t = Transport::Tls(42);
        tls_t.close();
        assert!(tls_t.write_all(b"x").unwrap_err().contains("closed"));
        let mut b = [0u8; 1];
        assert!(tls_t.read(&mut b).unwrap_err().contains("closed"));
    }
}
