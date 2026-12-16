use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const TOKEN_PREFIX: &str = "nx1_";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenPayload {
    pub v: u8,
    pub e: String,
    pub id: String,
    pub s: String,
    pub p: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedToken {
    pub edge_addr: String,
    pub tunnel_id: [u8; 16],
    pub secret: [u8; 32],
    pub cert_pin: [u8; 32],
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("token prefix missing")]
    Prefix,
    #[error("token encoding is invalid")]
    Encoding,
    #[error("token payload is invalid")]
    Payload,
    #[error("unsupported token version")]
    Version,
    #[error("token field is invalid: {0}")]
    Field(&'static str),
}

pub fn encode_token(payload: &TokenPayload) -> String {
    let json = serde_json::to_vec(payload).expect("token payload serializes");
    format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

pub fn decode_token(token: &str) -> Result<DecodedToken, TokenError> {
    let token = token.trim();
    let body = token.strip_prefix(TOKEN_PREFIX).ok_or(TokenError::Prefix)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(body.as_bytes())
        .map_err(|_| TokenError::Encoding)?;
    let payload: TokenPayload = serde_json::from_slice(&bytes).map_err(|_| TokenError::Payload)?;
    if payload.v != 1 {
        return Err(TokenError::Version);
    }
    if payload.e.is_empty() || payload.e.len() > 255 {
        return Err(TokenError::Field("edge"));
    }
    let uuid = Uuid::parse_str(&payload.id).map_err(|_| TokenError::Field("id"))?;
    let secret_vec = URL_SAFE_NO_PAD
        .decode(payload.s.as_bytes())
        .map_err(|_| TokenError::Field("secret"))?;
    let secret: [u8; 32] = secret_vec
        .try_into()
        .map_err(|_| TokenError::Field("secret"))?;
    let pin_vec = hex::decode(&payload.p).map_err(|_| TokenError::Field("pin"))?;
    let cert_pin: [u8; 32] = pin_vec.try_into().map_err(|_| TokenError::Field("pin"))?;
    Ok(DecodedToken {
        edge_addr: payload.e,
        tunnel_id: *uuid.as_bytes(),
        secret,
        cert_pin,
    })
}

pub fn hash_secret(secret: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret);
    hex::encode(hasher.finalize())
}

pub fn generate_secret() -> Result<[u8; 32], getrandom::Error> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf)?;
    Ok(buf)
}

pub fn new_tunnel_id() -> Uuid {
    Uuid::new_v4()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> TokenPayload {
        TokenPayload {
            v: 1,
            e: "203.0.113.10:443".into(),
            id: new_tunnel_id().to_string(),
            s: URL_SAFE_NO_PAD.encode(generate_secret().unwrap()),
            p: "ab".repeat(32),
        }
    }

    #[test]
    fn token_roundtrip() {
        let p = payload();
        let token = encode_token(&p);
        assert!(token.starts_with(TOKEN_PREFIX));
        let decoded = decode_token(&token).unwrap();
        assert_eq!(decoded.edge_addr, p.e);
        assert_eq!(hex::encode(decoded.tunnel_id), p.id.replace('-', ""));
        assert_eq!(hex::encode(decoded.cert_pin), p.p);
        assert_eq!(
            hex::encode(decoded.secret),
            hex::encode(URL_SAFE_NO_PAD.decode(p.s).unwrap())
        );
    }

    #[test]
    fn token_rejects_bad_prefix_version_and_base64() {
        assert_eq!(decode_token("abc"), Err(TokenError::Prefix));
        let mut p = payload();
        p.v = 2;
        assert_eq!(decode_token(&encode_token(&p)), Err(TokenError::Version));
        assert_eq!(decode_token("nx1_!!!"), Err(TokenError::Encoding));
    }

    #[test]
    fn token_rejects_wrong_field_lengths() {
        let mut p = payload();
        p.p = "00".into();
        assert_eq!(
            decode_token(&encode_token(&p)),
            Err(TokenError::Field("pin"))
        );
        let mut p = payload();
        p.s = URL_SAFE_NO_PAD.encode([1u8; 16]);
        assert_eq!(
            decode_token(&encode_token(&p)),
            Err(TokenError::Field("secret"))
        );
    }

    #[test]
    fn secret_hash_is_hex_sha256() {
        let secret = [7u8; 32];
        let hash = hash_secret(&secret);
        assert_eq!(hash.len(), 64);
        assert_ne!(hash, hash_secret(&[8u8; 32]));
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
