pub const AUTH_MAGIC: &[u8; 4] = b"NEXO";
pub const PROTOCOL_VERSION: u8 = 1;
pub const AGENT_ALPN: &[u8] = b"nexo-agent/1";
pub const AUTH_FRAME_LEN: usize = 4 + 1 + 16 + 32;
pub const STREAM_OK: u8 = 0;
pub const MAX_HOST_LEN: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthStatus {
    Ok = 0,
    AuthFailed = 1,
    RateLimited = 2,
}

impl AuthStatus {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::AuthFailed),
            2 => Some(Self::RateLimited),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthFrame {
    pub tunnel_id: [u8; 16],
    pub secret: [u8; 32],
}

impl AuthFrame {
    pub fn encode(&self) -> [u8; AUTH_FRAME_LEN] {
        let mut out = [0u8; AUTH_FRAME_LEN];
        out[..4].copy_from_slice(AUTH_MAGIC);
        out[4] = PROTOCOL_VERSION;
        out[5..21].copy_from_slice(&self.tunnel_id);
        out[21..53].copy_from_slice(&self.secret);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != AUTH_FRAME_LEN {
            return Err(ProtocolError::FrameLength);
        }
        if &bytes[..4] != AUTH_MAGIC {
            return Err(ProtocolError::Magic);
        }
        if bytes[4] != PROTOCOL_VERSION {
            return Err(ProtocolError::Version);
        }
        let mut tunnel_id = [0u8; 16];
        tunnel_id.copy_from_slice(&bytes[5..21]);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes[21..53]);
        Ok(Self { tunnel_id, secret })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamKind {
    Tcp = 0,
    Udp = 1,
}

impl StreamKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Tcp),
            1 => Some(Self::Udp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOpen {
    pub host: String,
    pub port: u16,
    pub kind: StreamKind,
}

impl StreamOpen {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        validate_host(&self.host)?;
        if self.port == 0 {
            return Err(ProtocolError::Port);
        }
        let host = self.host.as_bytes();
        let mut out = Vec::with_capacity(1 + host.len() + 3);
        out.push(host.len() as u8);
        out.extend_from_slice(host);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.push(self.kind as u8);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let (&len, rest) = bytes.split_first().ok_or(ProtocolError::FrameLength)?;
        let len = len as usize;
        if len == 0 || rest.len() != len + 3 {
            return Err(ProtocolError::FrameLength);
        }
        let host = std::str::from_utf8(&rest[..len])
            .map_err(|_| ProtocolError::Host)?
            .to_string();
        validate_host(&host)?;
        let port = u16::from_be_bytes([rest[len], rest[len + 1]]);
        if port == 0 {
            return Err(ProtocolError::Port);
        }
        let kind = StreamKind::from_u8(rest[len + 2]).ok_or(ProtocolError::Kind)?;
        Ok(Self { host, port, kind })
    }
}

pub fn validate_host(host: &str) -> Result<(), ProtocolError> {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(ProtocolError::Host);
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == ':' || c == '\\')
    {
        return Err(ProtocolError::Host);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("invalid frame length")]
    FrameLength,
    #[error("invalid magic")]
    Magic,
    #[error("unsupported protocol version")]
    Version,
    #[error("invalid host")]
    Host,
    #[error("invalid port")]
    Port,
    #[error("invalid stream kind")]
    Kind,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_frame_roundtrip() {
        let frame = AuthFrame {
            tunnel_id: [1u8; 16],
            secret: [2u8; 32],
        };
        let encoded = frame.encode();
        assert_eq!(encoded.len(), 53);
        assert_eq!(&encoded[..4], b"NEXO");
        assert_eq!(AuthFrame::decode(&encoded), Ok(frame));
    }

    #[test]
    fn auth_frame_rejects_bad_magic_version_length() {
        let mut encoded = AuthFrame {
            tunnel_id: [0u8; 16],
            secret: [0u8; 32],
        }
        .encode();
        assert_eq!(
            AuthFrame::decode(&encoded[..52]),
            Err(ProtocolError::FrameLength)
        );
        encoded[4] = 9;
        assert_eq!(AuthFrame::decode(&encoded), Err(ProtocolError::Version));
        encoded[4] = 1;
        encoded[0] = b'X';
        assert_eq!(AuthFrame::decode(&encoded), Err(ProtocolError::Magic));
    }

    #[test]
    fn stream_open_roundtrip() {
        for kind in [StreamKind::Tcp, StreamKind::Udp] {
            let open = StreamOpen {
                host: "mi-servicio".into(),
                port: 8080,
                kind,
            };
            let encoded = open.encode().unwrap();
            assert_eq!(StreamOpen::decode(&encoded), Ok(open));
        }
    }

    #[test]
    fn stream_open_rejects_invalid_hosts_and_ports() {
        for host in ["", "a b", "http://x", "a/b", "a:b", "a\\b", "a\nb"] {
            let open = StreamOpen {
                host: host.into(),
                port: 80,
                kind: StreamKind::Tcp,
            };
            assert!(open.encode().is_err(), "host {host:?} should be rejected");
        }
        let too_long = "a".repeat(256);
        assert!(
            StreamOpen {
                host: too_long,
                port: 80,
                kind: StreamKind::Tcp,
            }
            .encode()
            .is_err()
        );
        assert!(
            StreamOpen {
                host: "ok".into(),
                port: 0,
                kind: StreamKind::Tcp,
            }
            .encode()
            .is_err()
        );
        assert_eq!(
            StreamOpen::decode(&[0, 1, 0, 80, 0, 0]),
            Err(ProtocolError::FrameLength)
        );
        assert_eq!(
            StreamOpen::decode(&[1, b'a', 0, 0, 0]),
            Err(ProtocolError::Port)
        );
        assert_eq!(
            StreamOpen::decode(&[1, b'a', 0, 80, 9]),
            Err(ProtocolError::Kind)
        );
    }
}
