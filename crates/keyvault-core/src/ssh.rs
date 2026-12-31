//! SSH keys stored in entries the way KeePassXC (and KeeAgent) store them.
//!
//! An SSH key entry has the OpenSSH private key as an attachment and a `KeeAgent.settings`
//! attachment that names it and says whether the key may be used and whether it is added to
//! the agent when the database is opened. Key generation, parsing and (for passphrase-protected
//! keys) decryption are done by the `ssh-key` crate; nothing here implements cryptography.

use std::fmt;

use keepass::db::{fields, EntryRef, Times, Value};
use quick_xml::events::Event;
use quick_xml::Reader;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::model::{draft_fields, EntryDraft, EntryId, GroupId};
use crate::{Vault, VaultError};

/// Attachment that holds the KeeAgent settings (name fixed by KeeAgent / KeePassXC).
pub const KEEAGENT_SETTINGS: &str = "KeeAgent.settings";
/// Attachment names of keys keyvault generates.
pub const PRIVATE_KEY_NAME: &str = "id_ed25519";
pub const PUBLIC_KEY_NAME: &str = "id_ed25519.pub";
/// Template marker value of SSH key entries created by keyvault.
pub const SSH_TEMPLATE: &str = "ssh-key";

/// Errors around SSH keys in entries. Messages are shown in the UI as-is.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SshError {
    #[error("这个条目没有 SSH 密钥设置（KeeAgent.settings）")]
    NoSettings,
    #[error("SSH 密钥设置无法读取：{0}")]
    BadSettings(String),
    #[error("这个条目的私钥在外部文件里（{0}），keyvault 只支持放在附件里的私钥")]
    ExternalFile(String),
    #[error("找不到私钥附件「{0}」")]
    MissingAttachment(String),
    #[error("私钥无法读取：{0}")]
    BadKey(String),
    #[error("私钥有口令保护，用条目的密码解不开")]
    WrongPassphrase,
    #[error("生成 SSH 密钥失败：{0}")]
    Generate(String),
}

impl From<SshError> for VaultError {
    fn from(e: SshError) -> Self {
        VaultError::InvalidInput(e.to_string())
    }
}

/// KeeAgent entry settings, field by field as KeePassXC reads and writes them
/// (`KeeAgentSettings` in KeePassXC's `src/sshagent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeeAgentSettings {
    pub allow_use: bool,
    pub add_at_open: bool,
    pub remove_at_close: bool,
    pub confirm_when_adding: bool,
    pub lifetime_when_adding: bool,
    pub lifetime_seconds: u32,
    /// `attachment` or `file`.
    pub selected_type: String,
    pub attachment_name: String,
    pub save_attachment_to_temp_file: bool,
    pub file_name: String,
}

impl Default for KeeAgentSettings {
    /// KeePassXC's defaults (`KeeAgentSettings::reset`).
    fn default() -> Self {
        Self {
            allow_use: false,
            add_at_open: false,
            remove_at_close: false,
            confirm_when_adding: false,
            lifetime_when_adding: false,
            lifetime_seconds: 600,
            selected_type: "file".into(),
            attachment_name: String::new(),
            save_attachment_to_temp_file: false,
            file_name: String::new(),
        }
    }
}

impl KeeAgentSettings {
    /// Settings for a key in attachment `name`, used by the agent and added when the database
    /// is unlocked (if `add_at_open`) and removed when it is locked.
    pub fn for_attachment(name: &str, add_at_open: bool) -> Self {
        Self {
            allow_use: true,
            add_at_open,
            remove_at_close: true,
            selected_type: "attachment".into(),
            attachment_name: name.into(),
            ..Self::default()
        }
    }

    /// The bytes KeePassXC writes (`KeeAgentSettings::toXml`: Qt's `QXmlStreamWriter` with
    /// auto-formatting, 2-space indent, UTF-8).
    pub fn to_xml(&self) -> String {
        let b = |v: bool| if v { "true" } else { "false" };
        let text = |tag: &str, v: &str| {
            if v.is_empty() {
                format!("<{tag}/>")
            } else {
                format!("<{tag}>{}</{tag}>", escape(v))
            }
        };
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>{}</AllowUseOfSshKey>
  <AddAtDatabaseOpen>{}</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>{}</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>{}</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>{}</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>{}</LifetimeConstraintDuration>
  <Location>
    <SelectedType>{}</SelectedType>
    {}
    <SaveAttachmentToTempFile>{}</SaveAttachmentToTempFile>
    {}
  </Location>
</EntrySettings>
"#,
            b(self.allow_use),
            b(self.add_at_open),
            b(self.remove_at_close),
            b(self.confirm_when_adding),
            b(self.lifetime_when_adding),
            self.lifetime_seconds,
            escape(&self.selected_type),
            text("AttachmentName", &self.attachment_name),
            b(self.save_attachment_to_temp_file),
            text("FileName", &self.file_name),
        )
    }

    /// Parse settings written by KeePassXC (UTF-8) or KeeAgent (UTF-16 with BOM). Like
    /// KeePassXC, unknown elements are skipped and missing ones keep their defaults; a boolean
    /// is true when its text starts with "t" (any case).
    pub fn from_xml(data: &[u8]) -> Result<Self, SshError> {
        let text = decode_text(data)?;
        let mut reader = Reader::from_str(&text);
        let mut out = Self::default();
        let mut stack: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut root_seen = false;
        loop {
            match reader.read_event() {
                Err(e) => return Err(SshError::BadSettings(e.to_string())),
                Ok(Event::Eof) => break,
                Ok(Event::Start(e)) => {
                    let name = {
                        let n = e.local_name();
                        AsRef::<str>::as_ref(&n).to_string()
                    };
                    if stack.is_empty() {
                        if name != "EntrySettings" {
                            return Err(SshError::BadSettings("根元素不是 EntrySettings".into()));
                        }
                        root_seen = true;
                    }
                    stack.push(name);
                    cur.clear();
                }
                Ok(Event::Empty(e)) => {
                    let name = {
                        let n = e.local_name();
                        AsRef::<str>::as_ref(&n).to_string()
                    };
                    if stack.is_empty() && name == "EntrySettings" {
                        root_seen = true;
                    }
                    stack.push(name);
                    out.set(&stack, "");
                    stack.pop();
                }
                Ok(Event::Text(t)) => cur.push_str(&t),
                Ok(Event::GeneralRef(r)) => {
                    let name = r.to_string();
                    let c = match name.as_str() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => r.resolve_char_ref().ok().flatten(),
                    };
                    if let Some(c) = c {
                        cur.push(c);
                    }
                }
                Ok(Event::End(_)) => {
                    out.set(&stack, cur.trim());
                    cur.clear();
                    stack.pop();
                }
                Ok(_) => {}
            }
        }
        if !root_seen {
            return Err(SshError::BadSettings("没有 EntrySettings 元素".into()));
        }
        Ok(out)
    }

    fn set(&mut self, path: &[String], v: &str) {
        let flag = || v.to_lowercase().starts_with('t');
        let p: Vec<&str> = path.iter().map(String::as_str).collect();
        match p.as_slice() {
            ["EntrySettings", "AllowUseOfSshKey"] => self.allow_use = flag(),
            ["EntrySettings", "AddAtDatabaseOpen"] => self.add_at_open = flag(),
            ["EntrySettings", "RemoveAtDatabaseClose"] => self.remove_at_close = flag(),
            ["EntrySettings", "UseConfirmConstraintWhenAdding"] => {
                self.confirm_when_adding = flag()
            }
            ["EntrySettings", "UseLifetimeConstraintWhenAdding"] => {
                self.lifetime_when_adding = flag()
            }
            ["EntrySettings", "LifetimeConstraintDuration"] => {
                self.lifetime_seconds = v.parse().unwrap_or(0)
            }
            ["EntrySettings", "Location", "SelectedType"] => self.selected_type = v.into(),
            ["EntrySettings", "Location", "AttachmentName"] => self.attachment_name = v.into(),
            ["EntrySettings", "Location", "SaveAttachmentToTempFile"] => {
                self.save_attachment_to_temp_file = flag()
            }
            ["EntrySettings", "Location", "FileName"] => self.file_name = v.into(),
            _ => {}
        }
    }

    /// Whether the key lives in an attachment (the only location keyvault loads).
    pub fn in_attachment(&self) -> bool {
        self.selected_type == "attachment"
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// UTF-8 (optionally with BOM) or UTF-16 with BOM.
fn decode_text(data: &[u8]) -> Result<String, SshError> {
    let utf16 = |bytes: &[u8], le: bool| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        String::from_utf16(&units).map_err(|_| SshError::BadSettings("UTF-16 编码有误".into()))
    };
    let text = match data {
        [0xff, 0xfe, rest @ ..] => utf16(rest, true)?,
        [0xfe, 0xff, rest @ ..] => utf16(rest, false)?,
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8(rest.to_vec())
            .map_err(|_| SshError::BadSettings("UTF-8 编码有误".into()))?,
        _ => String::from_utf8(data.to_vec())
            .map_err(|_| SshError::BadSettings("UTF-8 编码有误".into()))?,
    };
    // quick-xml would reject a declaration that names UTF-16 for an already decoded string.
    Ok(text.replacen("encoding=\"UTF-16\"", "encoding=\"UTF-8\"", 1))
}

/// A newly generated key pair. The private key is OpenSSH PEM, held in [`Zeroizing`].
pub struct GeneratedKey {
    pub private_openssh: Zeroizing<String>,
    /// `ssh-ed25519 AAAA... comment`
    pub public_openssh: String,
    /// `SHA256:...`
    pub fingerprint: String,
}

impl fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("public_openssh", &self.public_openssh)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// Generate an ed25519 key pair from the OS random number generator.
pub fn generate_ed25519(comment: &str) -> Result<GeneratedKey, SshError> {
    let mut sk = PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519)
        .map_err(|e| SshError::Generate(e.to_string()))?;
    sk.set_comment(comment);
    let private_openssh = sk
        .to_openssh(LineEnding::LF)
        .map_err(|e| SshError::Generate(e.to_string()))?;
    let public_openssh = sk
        .public_key()
        .to_openssh()
        .map_err(|e| SshError::Generate(e.to_string()))?;
    Ok(GeneratedKey {
        private_openssh,
        public_openssh,
        fingerprint: sk.public_key().fingerprint(HashAlg::Sha256).to_string(),
    })
}

/// What to put in a new SSH key entry.
#[derive(Debug, Clone, Default)]
pub struct NewSshKey {
    pub title: String,
    pub username: String,
    /// Comment of the key (shown by `ssh-add -l`, ends up in `authorized_keys`).
    pub comment: String,
    /// Add the key to the agent whenever the database is unlocked.
    pub add_at_open: bool,
}

/// An SSH key entry as listed by [`Vault::ssh_keys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyEntry {
    pub id: EntryId,
    pub title: String,
    /// The parsed settings, or why they could not be read.
    pub settings: Result<KeeAgentSettings, String>,
}

/// Public facts about the key of an entry (readable without the passphrase).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicInfo {
    /// `ssh-ed25519 AAAA... comment`
    pub public_openssh: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub encrypted: bool,
}

impl Vault {
    /// Create an entry with a new ed25519 key in `group`: private and public key attachments
    /// and `KeeAgent.settings`, like KeePassXC's "SSH Agent" tab produces. The new entry has no
    /// history. Changes stay in memory until [`Vault::save`].
    pub fn create_ssh_key_entry(
        &mut self,
        group: GroupId,
        new: &NewSshKey,
    ) -> Result<(EntryId, GeneratedKey), VaultError> {
        let key = generate_ed25519(new.comment.trim())?;
        let draft = EntryDraft {
            title: new.title.clone(),
            username: new.username.clone(),
            template: Some(SSH_TEMPLATE.into()),
            ..EntryDraft::default()
        };
        let fields = draft_fields(self.db(), &draft)?;
        let settings = KeeAgentSettings::for_attachment(PRIVATE_KEY_NAME, new.add_at_open);
        let private = key.private_openssh.as_bytes().to_vec();
        let public = format!("{}\n", key.public_openssh).into_bytes();
        let mut g = self
            .db_mut()
            .group_mut(group)
            .ok_or(VaultError::GroupNotFound)?;
        let id = g
            .add_entry()
            .edit(|e| {
                e.fields = fields;
                crate::model::set_template(&mut e.custom_data, draft.template.as_deref());
                e.add_attachment(PRIVATE_KEY_NAME, Value::protected(private));
                e.add_attachment(PUBLIC_KEY_NAME, Value::unprotected(public));
                e.add_attachment(
                    KEEAGENT_SETTINGS,
                    Value::unprotected(settings.to_xml().into_bytes()),
                );
            })
            .id();
        Ok((id, key))
    }

    /// Entries with KeeAgent settings, in tree order, leaving out the recycle bin (KeePassXC
    /// does not load keys from there either).
    pub fn ssh_keys(&self) -> Vec<SshKeyEntry> {
        let mut out = Vec::new();
        for e in self.db().iter_all_entries() {
            if self.in_recycle_bin(e.parent().id()) {
                continue;
            }
            let Some(a) = e.attachment_by_name(KEEAGENT_SETTINGS) else {
                continue;
            };
            out.push(SshKeyEntry {
                id: e.id(),
                title: e.get(fields::TITLE).unwrap_or_default().to_string(),
                settings: KeeAgentSettings::from_xml(a.data.get()).map_err(|e| e.to_string()),
            });
        }
        out
    }

    /// The KeeAgent settings of an entry.
    pub fn ssh_settings(&self, id: EntryId) -> Result<KeeAgentSettings, VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        Ok(settings_of(&e)?)
    }

    /// Change the KeeAgent settings of an entry (the previous version goes to history).
    pub fn set_ssh_settings(
        &mut self,
        id: EntryId,
        settings: &KeeAgentSettings,
    ) -> Result<(), VaultError> {
        let xml = settings.to_xml().into_bytes();
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        if e.attachment_by_name(KEEAGENT_SETTINGS)
            .is_some_and(|a| *a.data.get() == xml)
        {
            return Ok(());
        }
        self.add_attachment(id, KEEAGENT_SETTINGS, xml, false)?;
        if let Some(mut e) = self.db_mut().entry_mut(id) {
            e.times.last_modification = Some(Times::now());
        }
        Ok(())
    }

    /// The private key of an entry, decrypted with the entry password when it has a
    /// passphrase (as KeePassXC does).
    pub fn ssh_private_key(&self, id: EntryId) -> Result<PrivateKey, VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        let settings = settings_of(&e)?;
        let key = parse_private(&e, &settings)?;
        if key.is_encrypted() {
            let pw = Zeroizing::new(e.get(fields::PASSWORD).unwrap_or_default().to_string());
            return key
                .decrypt(pw.as_bytes())
                .map_err(|_| SshError::WrongPassphrase.into());
        }
        Ok(key)
    }

    /// Public key, fingerprint and algorithm of an entry's key.
    pub fn ssh_public_info(&self, id: EntryId) -> Result<SshPublicInfo, VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        let settings = settings_of(&e)?;
        let key = parse_private(&e, &settings)?;
        let public = key.public_key();
        Ok(SshPublicInfo {
            public_openssh: public
                .to_openssh()
                .map_err(|e| SshError::BadKey(e.to_string()))?,
            fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
            algorithm: public.algorithm().to_string(),
            encrypted: key.is_encrypted(),
        })
    }
}

fn settings_of(e: &EntryRef<'_>) -> Result<KeeAgentSettings, SshError> {
    let a = e
        .attachment_by_name(KEEAGENT_SETTINGS)
        .ok_or(SshError::NoSettings)?;
    KeeAgentSettings::from_xml(a.data.get())
}

fn parse_private(e: &EntryRef<'_>, settings: &KeeAgentSettings) -> Result<PrivateKey, SshError> {
    if !settings.in_attachment() {
        return Err(SshError::ExternalFile(settings.file_name.clone()));
    }
    let a = e
        .attachment_by_name(&settings.attachment_name)
        .ok_or_else(|| SshError::MissingAttachment(settings.attachment_name.clone()))?;
    let pem = Zeroizing::new(
        String::from_utf8(a.data.get().clone())
            .map_err(|_| SshError::BadKey("不是文本格式的 OpenSSH 私钥".into()))?,
    );
    PrivateKey::from_openssh(pem.trim()).map_err(|e| SshError::BadKey(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What KeePassXC 2.7 / 2.8 writes for an attachment key (QXmlStreamWriter output).
    const KPXC_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>
  <Location>
    <SelectedType>attachment</SelectedType>
    <AttachmentName>id_ed25519</AttachmentName>
    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
    <FileName/>
  </Location>
</EntrySettings>
"#;

    #[test]
    fn writes_the_same_bytes_as_keepassxc() {
        let s = KeeAgentSettings::for_attachment("id_ed25519", true);
        assert_eq!(s.to_xml(), KPXC_XML);
        assert_eq!(KeeAgentSettings::from_xml(KPXC_XML.as_bytes()).unwrap(), s);
    }

    #[test]
    fn reads_keeagent_utf16_and_odd_values() {
        let xml = KPXC_XML
            .replace("encoding=\"UTF-8\"", "encoding=\"UTF-16\"")
            .replace("<AddAtDatabaseOpen>true", "<AddAtDatabaseOpen>True")
            .replace("<RemoveAtDatabaseClose>true", "<RemoveAtDatabaseClose>no")
            .replace("id_ed25519</", "a&amp;b</")
            .replace("<FileName/>", "<FileName></FileName><Extra>x</Extra>");
        let mut bytes = vec![0xff, 0xfe];
        for u in xml.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let s = KeeAgentSettings::from_xml(&bytes).unwrap();
        assert!(s.allow_use && s.add_at_open && !s.remove_at_close);
        assert_eq!(s.attachment_name, "a&b");
        assert!(s.in_attachment());
        // The name is escaped again when written.
        assert!(s
            .to_xml()
            .contains("<AttachmentName>a&amp;b</AttachmentName>"));
    }

    #[test]
    fn rejects_other_xml() {
        assert!(KeeAgentSettings::from_xml(b"<Other/>").is_err());
        assert!(KeeAgentSettings::from_xml(b"not xml at all").is_err());
        assert!(KeeAgentSettings::from_xml(&[0xff, 0xfe, 0x00, 0xd8]).is_err());
    }

    #[test]
    fn generated_key_round_trips_through_openssh_text() {
        let k = generate_ed25519("测试@keyvault").unwrap();
        assert!(k.public_openssh.starts_with("ssh-ed25519 AAAA"));
        assert!(k.public_openssh.ends_with(" 测试@keyvault"));
        assert!(k.fingerprint.starts_with("SHA256:"));
        let back = PrivateKey::from_openssh(k.private_openssh.as_str()).unwrap();
        assert_eq!(back.public_key().to_openssh().unwrap(), k.public_openssh);
        assert!(!back.is_encrypted());
        assert!(format!("{k:?}").contains("public_openssh"));
        assert!(!format!("{k:?}").contains("PRIVATE KEY"));
    }
}
