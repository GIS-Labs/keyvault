//! Client for the SSH agent: on Windows the OpenSSH Authentication Agent service at
//! `\\.\pipe\openssh-ssh-agent`, elsewhere the socket in `SSH_AUTH_SOCK`.
//!
//! Only the requests keyvault needs are implemented (draft-miller-ssh-agent): list identities,
//! add an identity (optionally with confirm / lifetime constraints, as KeeAgent settings can
//! ask for) and remove one. The private key wire format is the OpenSSH one produced by the
//! `ssh-key` crate. keyvault never starts, stops or reconfigures the agent service; when it is
//! not running, [`AgentError::NotRunning`] says how the user can start it.

use std::io::{self, Read, Write};
use std::time::Duration;

use ssh_encoding::Encode;
use ssh_key::{private::KeypairData, PrivateKey, PublicKey};
use zeroize::Zeroizing;

/// Default pipe of the Windows OpenSSH agent service.
pub const WINDOWS_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
const SSH_AGENT_CONSTRAIN_LIFETIME: u8 = 1;
const SSH_AGENT_CONSTRAIN_CONFIRM: u8 = 2;
/// Replies larger than this are treated as a protocol error (OpenSSH uses 256 KiB too).
const MAX_REPLY: usize = 256 * 1024;

/// Agent errors. Messages are shown in the UI as-is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    #[error("SSH 代理没有运行（Windows 服务「OpenSSH Authentication Agent」），密钥没有加入代理。keyvault 不会改动系统服务；要启用，请以管理员身份在 PowerShell 里运行：Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent")]
    NotRunning,
    #[error("SSH 代理拒绝了请求（{0}）")]
    Refused(&'static str),
    #[error("SSH 代理的回复无法识别：{0}")]
    Protocol(String),
    #[error("和 SSH 代理通信失败：{0}")]
    Io(String),
    #[error("这个私钥还有口令保护，不能直接加入代理")]
    EncryptedKey,
}

/// Restrictions for an added key, from the KeeAgent settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Constraints {
    /// Ask the user (agent-side) before every use.
    pub confirm: bool,
    /// Remove the key automatically after this many seconds.
    pub lifetime: Option<u32>,
}

/// One key held by the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Public key blob (wire format), as used to remove it.
    pub blob: Vec<u8>,
    pub comment: String,
}

/// What keyvault needs from an SSH agent. [`SystemAgent`] talks to the real one; tests use
/// fakes.
pub trait KeyAgent: Send {
    fn add(&self, key: &PrivateKey, comment: &str, c: Constraints) -> Result<(), AgentError>;
    fn remove(&self, key: &PublicKey) -> Result<(), AgentError>;
    fn list(&self) -> Result<Vec<Identity>, AgentError>;
}

/// The user's SSH agent.
#[derive(Debug, Clone)]
pub struct SystemAgent {
    path: String,
}

impl Default for SystemAgent {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemAgent {
    /// On Windows `SSH_AUTH_SOCK` is used only when it names a pipe (`\\.\pipe\...`): Git for
    /// Windows sets it to MSYS socket paths that native programs cannot open.
    pub fn new() -> Self {
        let env = std::env::var("SSH_AUTH_SOCK").unwrap_or_default();
        let path = if cfg!(windows) {
            if env.starts_with(r"\\.\pipe\") {
                env
            } else {
                WINDOWS_PIPE.to_string()
            }
        } else {
            env
        };
        Self { path }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn request(&self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut stream = self.connect()?;
        transact(&mut stream, msg_type, payload)
    }

    #[cfg(windows)]
    fn connect(&self) -> Result<std::fs::File, AgentError> {
        // ERROR_PIPE_BUSY: all pipe instances are in use; retry for a moment.
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut tries = 0;
        loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.path)
            {
                Ok(f) => return Ok(f),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(connect_error(e)),
            }
        }
    }

    #[cfg(unix)]
    fn connect(&self) -> Result<std::os::unix::net::UnixStream, AgentError> {
        if self.path.is_empty() {
            return Err(AgentError::NotRunning);
        }
        let s = std::os::unix::net::UnixStream::connect(&self.path).map_err(connect_error)?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        Ok(s)
    }
}

fn connect_error(e: io::Error) -> AgentError {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => AgentError::NotRunning,
        _ => AgentError::Io(e.to_string()),
    }
}

impl KeyAgent for SystemAgent {
    fn add(&self, key: &PrivateKey, comment: &str, c: Constraints) -> Result<(), AgentError> {
        let (msg_type, payload) = add_request(key, comment, c)?;
        expect_success(&self.request(msg_type, &payload)?, "加入密钥")
    }

    fn remove(&self, key: &PublicKey) -> Result<(), AgentError> {
        expect_success(
            &self.request(SSH_AGENTC_REMOVE_IDENTITY, &remove_request(key)?)?,
            "移除密钥",
        )
    }

    fn list(&self) -> Result<Vec<Identity>, AgentError> {
        parse_identities(&self.request(SSH_AGENTC_REQUEST_IDENTITIES, &[])?)
    }
}

fn put_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// `SSH_AGENTC_ADD_IDENTITY` (or `_ADD_ID_CONSTRAINED`) payload: the key pair in OpenSSH wire
/// format (key type, public and private parts), the comment, then any constraints.
pub fn add_request(
    key: &PrivateKey,
    comment: &str,
    c: Constraints,
) -> Result<(u8, Zeroizing<Vec<u8>>), AgentError> {
    let kp: &KeypairData = key.key_data();
    if kp.is_encrypted() {
        return Err(AgentError::EncryptedKey);
    }
    let len = kp
        .encoded_len()
        .map_err(|e| AgentError::Protocol(e.to_string()))?;
    // Sized up front so the secret is never copied by a reallocation.
    let mut payload = Zeroizing::new(Vec::with_capacity(len + comment.len() + 16));
    kp.encode(&mut *payload)
        .map_err(|e| AgentError::Protocol(e.to_string()))?;
    put_string(&mut payload, comment.as_bytes());
    let mut msg_type = SSH_AGENTC_ADD_IDENTITY;
    if let Some(secs) = c.lifetime {
        payload.push(SSH_AGENT_CONSTRAIN_LIFETIME);
        payload.extend_from_slice(&secs.to_be_bytes());
        msg_type = SSH_AGENTC_ADD_ID_CONSTRAINED;
    }
    if c.confirm {
        payload.push(SSH_AGENT_CONSTRAIN_CONFIRM);
        msg_type = SSH_AGENTC_ADD_ID_CONSTRAINED;
    }
    Ok((msg_type, payload))
}

/// `SSH_AGENTC_REMOVE_IDENTITY` payload: the public key blob.
pub fn remove_request(key: &PublicKey) -> Result<Vec<u8>, AgentError> {
    let blob = key
        .to_bytes()
        .map_err(|e| AgentError::Protocol(e.to_string()))?;
    let mut payload = Vec::with_capacity(blob.len() + 4);
    put_string(&mut payload, &blob);
    Ok(payload)
}

/// Send one request and read one reply (length-prefixed messages).
pub fn transact<S: Read + Write>(
    stream: &mut S,
    msg_type: u8,
    payload: &[u8],
) -> Result<Vec<u8>, AgentError> {
    let io_err = |e: io::Error| AgentError::Io(e.to_string());
    let mut msg = Zeroizing::new(Vec::with_capacity(payload.len() + 5));
    msg.extend_from_slice(&((payload.len() + 1) as u32).to_be_bytes());
    msg.push(msg_type);
    msg.extend_from_slice(payload);
    stream.write_all(&msg).map_err(io_err)?;
    stream.flush().map_err(io_err)?;
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).map_err(io_err)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_REPLY {
        return Err(AgentError::Protocol(format!("回复长度 {len}")));
    }
    let mut reply = vec![0u8; len];
    stream.read_exact(&mut reply).map_err(io_err)?;
    Ok(reply)
}

fn expect_success(reply: &[u8], what: &'static str) -> Result<(), AgentError> {
    match reply.first() {
        Some(&SSH_AGENT_SUCCESS) => Ok(()),
        Some(&SSH_AGENT_FAILURE) => Err(AgentError::Refused(what)),
        other => Err(AgentError::Protocol(format!("{what}：类型 {other:?}"))),
    }
}

/// Parse `SSH_AGENT_IDENTITIES_ANSWER`.
pub fn parse_identities(reply: &[u8]) -> Result<Vec<Identity>, AgentError> {
    let bad = || AgentError::Protocol("身份列表格式不对".into());
    if reply.first() != Some(&SSH_AGENT_IDENTITIES_ANSWER) {
        return Err(AgentError::Protocol(format!(
            "列出密钥：类型 {:?}",
            reply.first()
        )));
    }
    let mut pos = 1;
    let mut take = |n: usize| -> Result<&[u8], AgentError> {
        let s = reply.get(pos..pos + n).ok_or_else(bad)?;
        pos += n;
        Ok(s)
    };
    let u32_at = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let count = u32_at(take(4)?);
    let mut out = Vec::new();
    for _ in 0..count {
        let n = u32_at(take(4)?);
        let blob = take(n)?.to_vec();
        let n = u32_at(take(4)?);
        let comment = String::from_utf8_lossy(take(n)?).into_owned();
        out.push(Identity { blob, comment });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::Algorithm;

    /// A stream that records what was written and replies with canned bytes.
    struct Fake {
        written: Vec<u8>,
        reply: io::Cursor<Vec<u8>>,
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buf)
        }
    }

    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn fake(reply: &[u8]) -> Fake {
        let mut r = (reply.len() as u32).to_be_bytes().to_vec();
        r.extend_from_slice(reply);
        Fake {
            written: Vec::new(),
            reply: io::Cursor::new(r),
        }
    }

    fn key() -> PrivateKey {
        PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap()
    }

    #[test]
    fn ed25519_add_request_matches_openssh_layout() {
        let k = key();
        let (t, p) = add_request(&k, "c", Constraints::default()).unwrap();
        assert_eq!(t, SSH_AGENTC_ADD_IDENTITY);
        let kp = k.key_data().ed25519().unwrap();
        let mut want = Vec::new();
        put_string(&mut want, b"ssh-ed25519");
        put_string(&mut want, kp.public.as_ref());
        let mut secret = kp.private.to_bytes().to_vec();
        secret.extend_from_slice(kp.public.as_ref());
        put_string(&mut want, &secret);
        put_string(&mut want, b"c");
        assert_eq!(*p, want);
    }

    #[test]
    fn constraints_switch_to_constrained_add() {
        let k = key();
        let c = Constraints {
            confirm: true,
            lifetime: Some(600),
        };
        let (t, p) = add_request(&k, "c", c).unwrap();
        assert_eq!(t, SSH_AGENTC_ADD_ID_CONSTRAINED);
        assert!(p.ends_with(&[1, 0, 0, 2, 0x58, 2]));
    }

    #[test]
    fn transact_frames_messages_and_reads_reply() {
        let mut f = fake(&[SSH_AGENT_SUCCESS]);
        let r = transact(&mut f, SSH_AGENTC_REMOVE_IDENTITY, b"xy").unwrap();
        assert_eq!(r, vec![SSH_AGENT_SUCCESS]);
        assert_eq!(
            f.written,
            vec![0, 0, 0, 3, SSH_AGENTC_REMOVE_IDENTITY, b'x', b'y']
        );
        assert_eq!(expect_success(&r, "x"), Ok(()));
        assert_eq!(
            expect_success(&[SSH_AGENT_FAILURE], "x"),
            Err(AgentError::Refused("x"))
        );
        // Truncated and oversized replies are errors, not panics.
        let mut f = Fake {
            written: vec![],
            reply: io::Cursor::new(vec![0, 0, 0, 9, 1]),
        };
        assert!(matches!(transact(&mut f, 11, &[]), Err(AgentError::Io(_))));
        let mut f = Fake {
            written: vec![],
            reply: io::Cursor::new(vec![0xff, 0, 0, 0]),
        };
        assert!(matches!(
            transact(&mut f, 11, &[]),
            Err(AgentError::Protocol(_))
        ));
    }

    #[test]
    fn identities_answer_is_parsed() {
        let k = key();
        let blob = k.public_key().to_bytes().unwrap();
        let mut r = vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 1];
        put_string(&mut r, &blob);
        put_string(&mut r, "注释".as_bytes());
        let ids = parse_identities(&r).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].blob, blob);
        assert_eq!(ids[0].comment, "注释");
        assert_eq!(remove_request(k.public_key()).unwrap()[4..], blob[..]);
        // Count larger than the data: error.
        assert!(parse_identities(&[SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 2]).is_err());
        assert!(parse_identities(&[SSH_AGENT_FAILURE]).is_err());
    }

    #[test]
    fn encrypted_keys_are_not_sent() {
        let k = key().encrypt(&mut rand_core::OsRng, "口令").unwrap();
        assert_eq!(
            add_request(&k, "c", Constraints::default()).unwrap_err(),
            AgentError::EncryptedKey
        );
    }
}
