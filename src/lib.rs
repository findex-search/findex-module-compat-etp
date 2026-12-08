//! `compat-etp`: a Module that lets the Everything app (voidtools) search findex over ETP, which is
//! FTP plus `SITE EVERYTHING` commands. Built as a WebAssembly component (`wasm32-wasip2`) and
//! loaded by the core; each TCP connection runs in its own instance.
//!
//! Scope: control channel only (login, options, queries). No data channel yet, so no `LIST`/`RETR`
//! downloads. ETP is plaintext by design; bind it to trusted networks only. Log in with a findex
//! User name and one of that User's API Tokens as the password (never the account password);
//! every Query only sees that User's Devices.

mod session;

pub use session::{EtpHost, EtpSettings, Flow, PathStyle, Session};

/// Longest command line accepted, so a client can't make the Module buffer without bound.
pub const MAX_LINE: usize = 64 * 1024;

/// One connection: the Session plus bytes of a command line not yet complete.
#[derive(Debug, Default)]
pub struct Connection {
    session: Session,
    pending: Vec<u8>,
}

impl Connection {
    /// A new connection with the given Settings.
    #[must_use]
    pub fn new(settings: EtpSettings) -> Self {
        Self {
            session: Session::new(settings),
            pending: Vec::new(),
        }
    }

    /// Feeds received bytes; returns the replies for every complete line and whether to close.
    pub fn receive(&mut self, data: &[u8], host: &dyn EtpHost) -> (Vec<u8>, Flow) {
        self.pending.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(end) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            let text = String::from_utf8_lossy(&line);
            let (reply, flow) = self
                .session
                .handle(text.trim_end_matches(['\r', '\n']), host);
            out.extend_from_slice(reply.as_bytes());
            if flow == Flow::Close {
                return (out, Flow::Close);
            }
        }
        if self.pending.len() > MAX_LINE {
            out.extend_from_slice(b"500 Command line too long.\r\n");
            return (out, Flow::Close);
        }
        (out, Flow::Continue)
    }
}

#[cfg(target_arch = "wasm32")]
mod guest;

#[cfg(test)]
mod tests {
    use super::*;
    use findex_proto::v1::{QueryRequest, QueryResponse};

    struct NoUsers;
    impl EtpHost for NoUsers {
        fn login(&self, _: &str, _: &str) -> Option<u64> {
            None
        }
        fn query(&self, _: u64, _: &QueryRequest) -> Result<QueryResponse, String> {
            Err("no".into())
        }
    }

    #[test]
    fn lines_split_across_reads_are_joined() {
        let mut c = Connection::default();
        assert_eq!(c.receive(b"NO", &NoUsers), (Vec::new(), Flow::Continue));
        let (out, flow) = c.receive(b"OP\r\nQUIT\r\nNOOP\r\n", &NoUsers);
        assert_eq!(out, b"200 OK.\r\n221 Goodbye.\r\n");
        assert_eq!(flow, Flow::Close);
    }

    #[test]
    fn overlong_line_closes() {
        let mut c = Connection::default();
        let (out, flow) = c.receive(&vec![b'a'; MAX_LINE + 1], &NoUsers);
        assert_eq!(flow, Flow::Close);
        assert!(out.starts_with(b"500 "));
    }
}
