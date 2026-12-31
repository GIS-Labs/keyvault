//! Key file checks that keepass-rs does not do.
//!
//! keepass-rs accepts every key file format KeePass knows (XML v1/v2, 32-byte binary,
//! 64-char hex, any other file hashed), but it does not verify the checksum stored in
//! XML v2 (`.keyx`) files, and silently falls back to the raw text when the v2 hex data is
//! invalid. KeePassXC rejects both cases, so we do too: a damaged `.keyx` must fail with a
//! clear message instead of producing a different key.

use quick_xml::events::Event;
use quick_xml::Reader;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyFileError {
    #[error("XML 密钥文件格式错误：{0}")]
    Xml(String),
    #[error("2.0 版密钥文件缺少密钥数据")]
    MissingData,
    #[error("2.0 版密钥文件的密钥数据不是有效的十六进制")]
    InvalidHex,
    #[error("密钥文件校验和不匹配，文件可能已损坏")]
    ChecksumMismatch,
}

/// What [`check`] found out about a key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileKind {
    /// KeePass XML key file version 2.0 (`.keyx`), checksum verified.
    XmlV2,
    /// KeePass XML key file version 1.0 (`.key`).
    XmlV1,
    /// Any other file (binary, hex or arbitrary file that gets hashed); keepass-rs handles it.
    Other,
}

/// Validate a key file's content the way KeePassXC does before it is used to unlock.
pub fn check(data: &[u8]) -> Result<KeyFileKind, KeyFileError> {
    let Some(xml) = parse_xml(data) else {
        return Ok(KeyFileKind::Other);
    };
    let xml = xml?;
    if !xml.version.as_deref().unwrap_or("").starts_with("2.") {
        return Ok(KeyFileKind::XmlV1);
    }
    let text = xml.data.ok_or(KeyFileError::MissingData)?;
    let compact: Zeroizing<String> =
        Zeroizing::new(text.chars().filter(|c| !c.is_whitespace()).collect());
    if compact.is_empty() {
        return Err(KeyFileError::MissingData);
    }
    let key =
        Zeroizing::new(hex::decode(compact.as_bytes()).map_err(|_| KeyFileError::InvalidHex)?);
    if let Some(hash) = xml.hash {
        let digest = Sha256::digest(&key[..]);
        let want = hex::decode(hash.trim()).map_err(|_| KeyFileError::ChecksumMismatch)?;
        if want.as_slice() != &digest[..4] {
            return Err(KeyFileError::ChecksumMismatch);
        }
    }
    Ok(KeyFileKind::XmlV2)
}

struct XmlKeyFile {
    version: Option<String>,
    data: Option<Zeroizing<String>>,
    hash: Option<String>,
}

/// `None` when the file is not a KeePass XML key file at all (then it is a binary/hex/hashed
/// key file and not our business), `Some(Err)` when it is one but malformed.
fn parse_xml(data: &[u8]) -> Option<Result<XmlKeyFile, KeyFileError>> {
    let body = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let trimmed = body.trim_ascii_start();
    if !trimmed.starts_with(b"<") || !contains(body, b"<KeyFile") {
        return None;
    }
    let mut reader = Reader::from_reader(body);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut out = XmlKeyFile {
        version: None,
        data: None,
        hash: None,
    };
    let path = |stack: &[String], want: &[&str]| {
        stack.len() == want.len() && stack.iter().zip(want).all(|(a, b)| a == b)
    };
    loop {
        let ev = match reader.read_event_into(&mut buf) {
            Ok(ev) => ev,
            Err(e) => return Some(Err(KeyFileError::Xml(e.to_string()))),
        };
        match ev {
            Event::Eof => break,
            Event::Start(e) => {
                stack.push(e.name().as_ref().to_string());
                if path(&stack, &["KeyFile", "Key", "Data"]) {
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == "Hash" {
                            out.hash = Some(a.value.into_owned());
                        }
                    }
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Text(t) => {
                let s = t.to_string();
                if path(&stack, &["KeyFile", "Meta", "Version"]) {
                    out.version = Some(s.trim().to_string());
                } else if path(&stack, &["KeyFile", "Key", "Data"]) {
                    out.data = Some(Zeroizing::new(s));
                }
            }
            _ => {}
        }
        buf.clear();
    }
    buf.iter_mut().for_each(|b| *b = 0);
    Some(Ok(out))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Build a KeePassXC-compatible XML v2 key file (`.keyx`) for the given 32 key bytes.
/// Used by tests and, later, by the "new database" flow.
pub fn make_keyx(key: &[u8; 32]) -> String {
    let hex = hex::encode_upper(key);
    let hash = hex::encode_upper(&Sha256::digest(key)[..4]);
    let lines: Vec<String> = hex
        .as_bytes()
        .chunks(32)
        .map(|line| {
            line.chunks(8)
                .map(|c| std::str::from_utf8(c).unwrap_or_default())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n    <Meta>\n        <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"{hash}\">\n            {}\n        </Data>\n    </Key>\n</KeyFile>\n",
        lines.join("\n            ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn generated_keyx_passes() {
        assert_eq!(check(make_keyx(&KEY).as_bytes()), Ok(KeyFileKind::XmlV2));
    }

    #[test]
    fn keyx_with_bom_and_crlf_passes() {
        let s = format!("\u{feff}{}", make_keyx(&KEY).replace('\n', "\r\n"));
        assert_eq!(check(s.as_bytes()), Ok(KeyFileKind::XmlV2));
    }

    #[test]
    fn tampered_data_fails_checksum() {
        let s = make_keyx(&KEY).replacen("0707", "0708", 1);
        assert_eq!(check(s.as_bytes()), Err(KeyFileError::ChecksumMismatch));
    }

    #[test]
    fn tampered_hash_fails_checksum() {
        let good = make_keyx(&KEY);
        let start = good.find("Hash=\"").unwrap() + 6;
        let mut s = good.clone();
        let c = if &good[start..start + 1] == "0" {
            "1"
        } else {
            "0"
        };
        s.replace_range(start..start + 1, c);
        assert_eq!(check(s.as_bytes()), Err(KeyFileError::ChecksumMismatch));
    }

    #[test]
    fn invalid_hex_rejected() {
        let s = make_keyx(&KEY).replacen("0707", "07ZZ", 1);
        assert_eq!(check(s.as_bytes()), Err(KeyFileError::InvalidHex));
    }

    #[test]
    fn v2_without_hash_is_accepted() {
        let s = make_keyx(&KEY);
        let start = s.find(" Hash=\"").unwrap();
        let end = s[start + 7..].find('"').unwrap() + start + 8;
        let s = format!("{}{}", &s[..start], &s[end..]);
        assert_eq!(check(s.as_bytes()), Ok(KeyFileKind::XmlV2));
    }

    #[test]
    fn v1_and_other_formats_pass_through() {
        let v1 = "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</Data></Key></KeyFile>";
        assert_eq!(check(v1.as_bytes()), Ok(KeyFileKind::XmlV1));
        assert_eq!(check(&[1u8; 32]), Ok(KeyFileKind::Other));
        assert_eq!(check(b"any old file <b>"), Ok(KeyFileKind::Other));
    }
}
