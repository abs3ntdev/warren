//! Minimal PostgreSQL frontend: startup, auth (trust, cleartext, MD5, SCRAM-SHA-256) and
//! the simple-query protocol. Enough to run INSERT / DELETE / DDL text statements.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub struct Conn {
    s: TcpStream,
}

/// Rows affected per statement (from CommandComplete tags) and the first column of any rows.
#[derive(Default, Debug)]
pub struct QueryResult {
    pub tags: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

fn msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(body.len() + 5);
    v.push(tag);
    v.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn cstr(v: &mut Vec<u8>, s: &str) {
    v.extend_from_slice(s.as_bytes());
    v.push(0);
}

fn error_text(body: &[u8]) -> String {
    // Fields: type byte + cstring, terminated by 0. Prefer S(everity) + M(essage) + D(etail).
    let mut sev = "";
    let mut m = String::new();
    let mut detail = "";
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let t = body[i];
        let end = body[i + 1..].iter().position(|b| *b == 0).map(|p| i + 1 + p).unwrap_or(body.len());
        let val = std::str::from_utf8(&body[i + 1..end]).unwrap_or("");
        match t {
            b'S' => sev = val,
            b'M' => m = val.to_string(),
            b'D' => detail = val,
            _ => {}
        }
        i = end + 1;
    }
    if detail.is_empty() { format!("{sev}: {m}") } else { format!("{sev}: {m} ({detail})") }
}

impl Conn {
    pub fn connect(addr: SocketAddr, user: &str, password: &str, db: &str, timeout: Duration) -> Result<Self, String> {
        let s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        let _ = s.set_nodelay(true);
        let mut c = Conn { s };
        let mut body = vec![];
        body.extend_from_slice(&196608u32.to_be_bytes()); // protocol 3.0
        for (k, v) in [("user", user), ("database", db), ("application_name", "warren-pg-querylog"), ("client_encoding", "UTF8")] {
            cstr(&mut body, k);
            cstr(&mut body, v);
        }
        body.push(0);
        let mut start = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        start.extend_from_slice(&body);
        c.write(&start)?;
        c.auth(user, password)?;
        // Wait for ReadyForQuery.
        loop {
            let (t, b) = c.read()?;
            match t {
                b'Z' => return Ok(c),
                b'E' => return Err(error_text(&b)),
                _ => {}
            }
        }
    }

    fn write(&mut self, b: &[u8]) -> Result<(), String> {
        self.s.write_all(b).map_err(|e| format!("write: {e}"))
    }

    fn read(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut h = [0u8; 5];
        self.s.read_exact(&mut h).map_err(|e| format!("read: {e}"))?;
        let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        if !(4..=64 << 20).contains(&len) {
            return Err(format!("bad message length {len}"));
        }
        let mut b = vec![0u8; len - 4];
        self.s.read_exact(&mut b).map_err(|e| format!("read: {e}"))?;
        Ok((h[0], b))
    }

    fn auth(&mut self, user: &str, password: &str) -> Result<(), String> {
        loop {
            let (t, b) = self.read()?;
            match t {
                b'E' => return Err(error_text(&b)),
                b'R' => {}
                _ => return Err(format!("unexpected message {:?} during auth", t as char)),
            }
            let code = u32::from_be_bytes(b[..4].try_into().map_err(|_| "short auth message")?);
            match code {
                0 => return Ok(()),
                3 => {
                    let mut p = vec![];
                    cstr(&mut p, password);
                    self.write(&msg(b'p', &p))?;
                }
                5 => {
                    let salt = &b[4..8];
                    let inner = format!("{:x}", md5::Md5::digest(format!("{password}{user}").as_bytes()));
                    let mut h = md5::Md5::new();
                    h.update(inner.as_bytes());
                    h.update(salt);
                    let mut p = vec![];
                    cstr(&mut p, &format!("md5{:x}", h.finalize()));
                    self.write(&msg(b'p', &p))?;
                }
                10 => return self.scram(&b[4..], password),
                n => return Err(format!("unsupported auth method {n}")),
            }
        }
    }

    fn scram(&mut self, mechs: &[u8], password: &str) -> Result<(), String> {
        if !mechs.split(|b| *b == 0).any(|m| m == b"SCRAM-SHA-256") {
            return Err("server does not offer SCRAM-SHA-256".into());
        }
        let mut nonce_raw = [0u8; 18];
        getrandom::fill(&mut nonce_raw).map_err(|e| format!("random: {e}"))?;
        let cnonce = B64.encode(nonce_raw);
        let first_bare = format!("n=,r={cnonce}");
        let mut body = vec![];
        cstr(&mut body, "SCRAM-SHA-256");
        let first = format!("n,,{first_bare}");
        body.extend_from_slice(&(first.len() as i32).to_be_bytes());
        body.extend_from_slice(first.as_bytes());
        self.write(&msg(b'p', &body))?;

        let (t, b) = self.read()?;
        if t == b'E' {
            return Err(error_text(&b));
        }
        if t != b'R' || b.len() < 4 || u32::from_be_bytes(b[..4].try_into().unwrap()) != 11 {
            return Err("expected SASLContinue".into());
        }
        let server_first = String::from_utf8_lossy(&b[4..]).to_string();
        let mut nonce = "";
        let mut salt = "";
        let mut iters = 0u32;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iters = v.parse().map_err(|_| "bad iteration count")?;
            }
        }
        if !nonce.starts_with(&cnonce) || iters == 0 {
            return Err("invalid SCRAM server-first message".into());
        }
        let salt = B64.decode(salt).map_err(|_| "bad SCRAM salt")?;
        let mut salted = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iters, &mut salted);
        let hmac = |k: &[u8], d: &[u8]| {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k).expect("hmac key");
            m.update(d);
            m.finalize().into_bytes()
        };
        let client_key = hmac(&salted, b"Client Key");
        let stored_key = Sha256::digest(client_key);
        let without_proof = format!("c=biws,r={nonce}");
        let auth_msg = format!("{first_bare},{server_first},{without_proof}");
        let sig = hmac(&stored_key, auth_msg.as_bytes());
        let proof: Vec<u8> = client_key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
        let final_msg = format!("{without_proof},p={}", B64.encode(proof));
        self.write(&msg(b'p', final_msg.as_bytes()))?;

        let (t, b) = self.read()?;
        if t == b'E' {
            return Err(error_text(&b));
        }
        let server_key = hmac(&salted, b"Server Key");
        let expect = format!("v={}", B64.encode(hmac(&server_key, auth_msg.as_bytes())));
        if t != b'R' || b.len() < 4 || u32::from_be_bytes(b[..4].try_into().unwrap()) != 12 || String::from_utf8_lossy(&b[4..]) != expect {
            return Err("SCRAM server signature mismatch".into());
        }
        let (t, b) = self.read()?;
        if t == b'E' {
            return Err(error_text(&b));
        }
        if t != b'R' || b.get(..4) != Some(&[0, 0, 0, 0]) {
            return Err("expected AuthenticationOk".into());
        }
        Ok(())
    }

    /// Run one or more `;`-separated statements via the simple-query protocol.
    pub fn query(&mut self, sql: &str) -> Result<QueryResult, String> {
        let mut b = vec![];
        cstr(&mut b, sql);
        self.write(&msg(b'Q', &b))?;
        let mut out = QueryResult::default();
        let mut err = None;
        loop {
            let (t, b) = self.read()?;
            match t {
                b'C' => out.tags.push(String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).to_string()),
                b'D' => {
                    let n = u16::from_be_bytes([b[0], b[1]]) as usize;
                    let mut i = 2;
                    let mut row = Vec::with_capacity(n);
                    for _ in 0..n {
                        let l = i32::from_be_bytes(b[i..i + 4].try_into().unwrap());
                        i += 4;
                        if l < 0 {
                            row.push(None);
                        } else {
                            row.push(Some(String::from_utf8_lossy(&b[i..i + l as usize]).to_string()));
                            i += l as usize;
                        }
                    }
                    out.rows.push(row);
                }
                b'E' => err = Some(error_text(&b)),
                b'Z' => return err.map_or(Ok(out), Err),
                _ => {}
            }
        }
    }
}

/// SQL string literal (standard_conforming_strings = on, the default since PG 9.1).
pub fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\0', "").replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn literal_escaping() {
        assert_eq!(super::lit("it's"), "'it''s'");
        assert_eq!(super::lit("a\0b"), "'ab'");
    }
}
