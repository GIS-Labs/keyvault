//! SSH key entries, templates, expiry and field references through the public API, saved and
//! reopened. Throwaway databases only.

use chrono::NaiveDate;
use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
use keyvault_core::keepass::Database;
use keyvault_core::ssh::{
    KeeAgentSettings, NewSshKey, KEEAGENT_SETTINGS, PRIVATE_KEY_NAME, PUBLIC_KEY_NAME, SSH_TEMPLATE,
};
use keyvault_core::ssh_key::{Algorithm, LineEnding, PrivateKey};
use keyvault_core::{
    make_key, parse_reference, title_reference, EntryDraft, GroupId, Vault, VaultError,
};
use zeroize::Zeroizing;

const PW: &str = "ssh-测试";

fn vault(dir: &std::path::Path) -> (Vault, GroupId) {
    let mut cfg = DatabaseConfig::default();
    cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
    let mut db = Database::with_config(cfg);
    db.root_mut().edit(|g| g.name = "根".into());
    let mut v = Vault::create(dir.join("ssh.kdbx"), db, make_key(Some(PW), None).unwrap()).unwrap();
    let g = v.add_group(v.group_tree().id, "SSH 密钥").unwrap();
    (v, g)
}

fn reopen(v: &Vault) -> Vault {
    Vault::open(v.path(), Some(PW), None).unwrap()
}

#[test]
fn new_ssh_key_entry_is_stored_like_keepassxc() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, g) = vault(dir.path());
    let (id, key) = v
        .create_ssh_key_entry(
            g,
            &NewSshKey {
                title: "GitHub SSH".into(),
                username: "git".into(),
                comment: "zhou@keyvault".into(),
                add_at_open: true,
            },
        )
        .unwrap();
    v.save().unwrap();
    let v = reopen(&v);

    let d = v.entry(id).unwrap();
    assert_eq!(d.title, "GitHub SSH");
    assert_eq!(d.template.as_deref(), Some(SSH_TEMPLATE));
    assert_eq!(d.history_len, 0, "a new entry has no history");
    let names: Vec<_> = d.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        names,
        [KEEAGENT_SETTINGS, PRIVATE_KEY_NAME, PUBLIC_KEY_NAME]
    );
    let private = d.attachments.iter().find(|a| a.name == PRIVATE_KEY_NAME);
    assert!(
        private.unwrap().protected,
        "private key is protected in memory"
    );

    let settings = v.ssh_settings(id).unwrap();
    assert_eq!(
        settings,
        KeeAgentSettings::for_attachment(PRIVATE_KEY_NAME, true)
    );
    let pem = v.attachment_data(id, PRIVATE_KEY_NAME).unwrap();
    assert!(pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
    let public = v.attachment_data(id, PUBLIC_KEY_NAME).unwrap();
    assert_eq!(*public, format!("{}\n", key.public_openssh).into_bytes());

    let info = v.ssh_public_info(id).unwrap();
    assert_eq!(info.public_openssh, key.public_openssh);
    assert_eq!(info.fingerprint, key.fingerprint);
    assert_eq!(info.algorithm, "ssh-ed25519");
    assert!(!info.encrypted);
    let sk = v.ssh_private_key(id).unwrap();
    assert_eq!(sk.public_key().to_openssh().unwrap(), key.public_openssh);

    let keys = v.ssh_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].id, id);
    assert!(keys[0].settings.as_ref().unwrap().add_at_open);
}

#[test]
fn settings_change_keeps_history_and_bin_entries_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, g) = vault(dir.path());
    let new = NewSshKey {
        title: "k".into(),
        comment: "c".into(),
        ..NewSshKey::default()
    };
    let (id, _) = v.create_ssh_key_entry(g, &new).unwrap();
    let mut s = v.ssh_settings(id).unwrap();
    assert!(!s.add_at_open);
    s.add_at_open = true;
    v.set_ssh_settings(id, &s).unwrap();
    assert_eq!(v.entry(id).unwrap().history_len, 1);
    // Same settings again: no new history version.
    v.set_ssh_settings(id, &s).unwrap();
    assert_eq!(v.entry(id).unwrap().history_len, 1);
    assert!(
        reopen_after_save(&mut v)
            .ssh_settings(id)
            .unwrap()
            .add_at_open
    );

    v.delete_entry(id).unwrap();
    assert!(
        v.ssh_keys().is_empty(),
        "keys in the recycle bin are not loaded"
    );
}

fn reopen_after_save(v: &mut Vault) -> Vault {
    v.save().unwrap();
    reopen(v)
}

#[test]
fn passphrase_keys_are_decrypted_with_the_entry_password() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, g) = vault(dir.path());
    let sk = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
    let enc = sk.encrypt(&mut rand_core::OsRng, "条目密码").unwrap();
    let pem = enc.to_openssh(LineEnding::LF).unwrap();
    let draft = EntryDraft {
        title: "带口令".into(),
        password: Zeroizing::new("条目密码".into()),
        ..EntryDraft::default()
    };
    let id = v.add_entry(g, &draft).unwrap();
    v.add_attachment(id, "id_ed25519", pem.as_bytes().to_vec(), true)
        .unwrap();
    let settings = KeeAgentSettings::for_attachment("id_ed25519", true);
    v.add_attachment(id, KEEAGENT_SETTINGS, settings.to_xml().into_bytes(), false)
        .unwrap();

    assert!(v.ssh_public_info(id).unwrap().encrypted);
    let back = v.ssh_private_key(id).unwrap();
    assert_eq!(back.public_key(), sk.public_key());

    let mut wrong = EntryDraft::from(&v.entry(id).unwrap());
    wrong.password = Zeroizing::new("错的".into());
    v.update_entry(id, &wrong).unwrap();
    let err = v.ssh_private_key(id).unwrap_err();
    assert!(matches!(err, VaultError::InvalidInput(m) if m.contains("口令")));
}

#[test]
fn file_location_and_missing_attachment_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, g) = vault(dir.path());
    let id = v.add_entry(g, &EntryDraft::default()).unwrap();
    let mut s = KeeAgentSettings::for_attachment("", true);
    s.selected_type = "file".into();
    s.file_name = r"C:\keys\id_rsa".into();
    v.add_attachment(id, KEEAGENT_SETTINGS, s.to_xml().into_bytes(), false)
        .unwrap();
    let e = v.ssh_private_key(id).unwrap_err().to_string();
    assert!(e.contains("外部文件"), "{e}");

    let s = KeeAgentSettings::for_attachment("nope", true);
    v.add_attachment(id, KEEAGENT_SETTINGS, s.to_xml().into_bytes(), false)
        .unwrap();
    let e = v.ssh_private_key(id).unwrap_err().to_string();
    assert!(e.contains("nope"), "{e}");
    // An entry without settings is not an SSH key.
    let plain = v.add_entry(g, &EntryDraft::default()).unwrap();
    assert!(v.ssh_settings(plain).is_err());
}

#[test]
fn expiry_and_template_are_kept_and_compared() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, g) = vault(dir.path());
    let when = NaiveDate::from_ymd_opt(2027, 3, 31)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let draft = EntryDraft {
        title: "GitHub 令牌".into(),
        password: Zeroizing::new("ghp_x".into()),
        expires: Some(when),
        template: Some("git-token".into()),
        ..EntryDraft::default()
    };
    let id = v.add_entry(g, &draft).unwrap();
    let v2 = reopen_after_save(&mut v);
    let d = v2.entry(id).unwrap();
    assert_eq!(d.expires, Some(when));
    assert_eq!(d.template.as_deref(), Some("git-token"));

    // Same draft: no change. Only the expiry: a change with history.
    assert!(!v.update_entry(id, &draft).unwrap());
    let later = EntryDraft {
        expires: None,
        ..draft.clone()
    };
    assert!(v.update_entry(id, &later).unwrap());
    let d = reopen_after_save(&mut v).entry(id).unwrap();
    assert_eq!(d.expires, None);
    assert_eq!(d.history_len, 1);
    assert_eq!(d.template.as_deref(), Some("git-token"));
}

#[test]
fn title_references_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, g) = vault(dir.path());
    let id = v.add_entry(g, &EntryDraft::default()).unwrap();
    let r = title_reference(id);
    assert!(r.starts_with("{REF:T@I:") && r.len() == "{REF:T@I:}".len() + 32);
    assert_eq!(parse_reference(&r), Some(id));
    assert_eq!(
        parse_reference(&r.to_lowercase().replace("ref", "REF")),
        Some(id)
    );
    assert_eq!(parse_reference("{REF:T@I:1234}"), None);
    assert_eq!(parse_reference("普通文字"), None);
}
