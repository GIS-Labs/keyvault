//! Data layer tests. Every database here is throwaway data in a temp directory.

use std::fs;
use std::path::{Path, PathBuf};

use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
use keyvault_core::keepass::db::fields;
use keyvault_core::keepass::Database;
use keyvault_core::{keyfile, make_key, BackupPolicy, DiskState, Vault, VaultError};

const PW: &str = "测试-主密码";

fn fast_db() -> Database {
    let mut cfg = DatabaseConfig::default();
    // Tests only: keep key derivation fast.
    cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
    let mut db = Database::with_config(cfg);
    let mut root = db.root_mut();
    let mut work = root.add_group();
    work.edit(|g| g.name = "工作".into());
    work.add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "GitHub");
        e.set_unprotected(fields::USERNAME, "gis-bot");
        e.set_protected(fields::PASSWORD, "v1");
    });
    db
}

fn new_vault(dir: &Path, keyfile: Option<&Path>) -> (PathBuf, Vault) {
    let path = dir.join("测试.kdbx");
    let key = make_key(Some(PW), keyfile).unwrap();
    let v = Vault::create(&path, fast_db(), key).unwrap();
    (path, v)
}

fn github_password(v: &Vault) -> String {
    v.db()
        .iter_all_entries()
        .find(|e| e.get_title() == Some("GitHub"))
        .unwrap()
        .get_password()
        .unwrap()
        .to_string()
}

fn set_github_password(v: &mut Vault, pw: &str) {
    let id = v
        .db()
        .iter_all_entries()
        .find(|e| e.get_title() == Some("GitHub"))
        .unwrap()
        .id();
    v.db_mut()
        .entry_mut(id)
        .unwrap()
        .edit_tracking(|e| e.set_protected(fields::PASSWORD, pw));
}

fn leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect()
}

#[test]
fn open_with_password() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(dir.path(), None);
    let v = Vault::open(&path, Some(PW), None).unwrap();
    assert_eq!(github_password(&v), "v1");
    assert!(v.opened_version().contains("4.1"), "{}", v.opened_version());
}

#[test]
fn wrong_password_is_reported_as_such() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(dir.path(), None);
    let err = Vault::open(&path, Some("wrong"), None).unwrap_err();
    assert!(matches!(err, VaultError::WrongKey), "{err:?}");
    assert!(matches!(
        Vault::open(&path, None, None).unwrap_err(),
        VaultError::NoCredentials
    ));
}

#[test]
fn password_plus_keyx() {
    let dir = tempfile::tempdir().unwrap();
    let kf = dir.path().join("k.keyx");
    fs::write(&kf, keyfile::make_keyx(&[42; 32])).unwrap();
    let (path, _) = new_vault(dir.path(), Some(&kf));
    // Both factors are required.
    assert!(matches!(
        Vault::open(&path, Some(PW), None).unwrap_err(),
        VaultError::WrongKey
    ));
    let v = Vault::open(&path, Some(PW), Some(&kf)).unwrap();
    assert_eq!(github_password(&v), "v1");

    // A damaged .keyx is rejected with a clear error instead of yielding a different key.
    let bad = dir.path().join("bad.keyx");
    let s = fs::read_to_string(&kf).unwrap();
    let data_start = s.find("<Data").unwrap();
    let text_start = data_start + s[data_start..].find('>').unwrap() + 1;
    let k = text_start
        + s[text_start..]
            .find(|c: char| c.is_ascii_hexdigit())
            .unwrap();
    let mut t = s.clone();
    let c = if &t[k..k + 1] == "0" { "1" } else { "0" };
    t.replace_range(k..k + 1, c);
    fs::write(&bad, t).unwrap();
    assert!(matches!(
        Vault::open(&path, Some(PW), Some(&bad)).unwrap_err(),
        VaultError::KeyFile(keyfile::KeyFileError::ChecksumMismatch)
    ));
}

#[test]
fn binary_keyfile_only() {
    let dir = tempfile::tempdir().unwrap();
    let kf = dir.path().join("k.key");
    fs::write(&kf, [9u8; 32]).unwrap();
    let path = dir.path().join("db.kdbx");
    let key = make_key(None, Some(&kf)).unwrap();
    Vault::create(&path, fast_db(), key).unwrap();
    let v = Vault::open(&path, None, Some(&kf)).unwrap();
    assert_eq!(github_password(&v), "v1");
}

#[test]
fn save_keeps_history_and_backups() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut v) = new_vault(dir.path(), None);
    v.set_backup_policy(BackupPolicy {
        keep: 3,
        ..Default::default()
    });
    for i in 2..=6 {
        set_github_password(&mut v, &format!("v{i}"));
        let r = v.save().unwrap();
        assert!(r.backup.is_some());
    }
    let v2 = Vault::open(&path, Some(PW), None).unwrap();
    assert_eq!(github_password(&v2), "v6");
    let e = v2
        .db()
        .iter_all_entries()
        .find(|e| e.get_title() == Some("GitHub"))
        .unwrap();
    let hist: Vec<String> = e
        .history
        .as_ref()
        .unwrap()
        .get_entries()
        .iter()
        .map(|h| h.get_password().unwrap().to_string())
        .collect();
    assert_eq!(hist, ["v5", "v4", "v3", "v2", "v1"]);

    // Rotation keeps the newest 3; each backup is a valid database with the previous state.
    let backups = v.backup_policy().list(&path).unwrap();
    assert_eq!(backups.len(), 3);
    assert!(backups[0].starts_with(dir.path().join(".keyvault-backups")));
    let newest = Vault::open(backups.last().unwrap(), Some(PW), None).unwrap();
    assert_eq!(github_password(&newest), "v5");
    assert!(leftovers(dir.path()).is_empty());
}

#[test]
fn external_change_is_never_overwritten_silently() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut ours) = new_vault(dir.path(), None);
    assert_eq!(ours.disk_state().unwrap(), DiskState::Unchanged);

    // Another writer (think KeePassXC) saves the file.
    let mut theirs = Vault::open(&path, Some(PW), None).unwrap();
    set_github_password(&mut theirs, "theirs");
    theirs.save().unwrap();

    set_github_password(&mut ours, "ours");
    assert_eq!(ours.disk_state().unwrap(), DiskState::Modified);
    assert!(matches!(
        ours.save().unwrap_err(),
        VaultError::ExternalChange
    ));
    // The file still has their change.
    let check = Vault::open(&path, Some(PW), None).unwrap();
    assert_eq!(github_password(&check), "theirs");

    // Reload picks up their version; saving works again afterwards.
    ours.reload().unwrap();
    assert_eq!(github_password(&ours), "theirs");
    set_github_password(&mut ours, "ours-after-reload");
    ours.save().unwrap();
    assert_eq!(
        github_password(&Vault::open(&path, Some(PW), None).unwrap()),
        "ours-after-reload"
    );
}

#[test]
fn overwrite_backs_up_the_external_version() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut ours) = new_vault(dir.path(), None);
    let mut theirs = Vault::open(&path, Some(PW), None).unwrap();
    set_github_password(&mut theirs, "theirs");
    theirs.save().unwrap();

    set_github_password(&mut ours, "ours");
    let r = ours.save_overwrite().unwrap();
    let b = Vault::open(r.backup.unwrap(), Some(PW), None).unwrap();
    assert_eq!(github_password(&b), "theirs");
    assert_eq!(
        github_password(&Vault::open(&path, Some(PW), None).unwrap()),
        "ours"
    );
}

#[test]
fn deleted_file_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut v) = new_vault(dir.path(), None);
    fs::remove_file(&path).unwrap();
    assert_eq!(v.disk_state().unwrap(), DiskState::Missing);
    assert!(matches!(v.save().unwrap_err(), VaultError::FileMissing));
}

#[test]
fn create_refuses_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = new_vault(dir.path(), None);
    let key = make_key(Some(PW), None).unwrap();
    assert!(Vault::create(&path, fast_db(), key).is_err());
}
