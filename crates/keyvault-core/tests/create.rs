//! New database creation. Every file here is throwaway data in a temp directory.

use keyvault_core::create::{create_database_with, default_config, ARGON2_MEMORY};
use keyvault_core::keepass::config::{
    DatabaseConfig, DatabaseVersion, KdfConfig, OuterCipherConfig,
};
use keyvault_core::keyfile::{check, KeyFileKind};
use keyvault_core::{create_database, Vault, VaultError, DEFAULT_GROUPS};

const PW: &str = "新库-主密码";

fn fast() -> DatabaseConfig {
    let mut cfg = default_config();
    cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
    cfg
}

fn group_names(v: &Vault) -> Vec<String> {
    v.group_tree()
        .children
        .iter()
        .map(|g| g.name.clone())
        .collect()
}

#[test]
fn defaults_match_keepassxc() {
    let cfg = default_config();
    assert!(matches!(cfg.version, DatabaseVersion::KDB4(_)));
    assert!(matches!(cfg.outer_cipher_config, OuterCipherConfig::AES256));
    assert!(matches!(
        cfg.kdf_config,
        KdfConfig::Argon2id {
            memory: ARGON2_MEMORY,
            ..
        }
    ));
}

#[test]
fn password_only_with_default_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("我的密码库.kdbx");
    let v = create_database(&path, PW, None).unwrap();
    assert_eq!(v.group_tree().name, "我的密码库");
    assert_eq!(group_names(&v), DEFAULT_GROUPS);
    drop(v);
    let v = Vault::open(&path, Some(PW), None).unwrap();
    assert_eq!(group_names(&v), DEFAULT_GROUPS);
    assert!(matches!(
        v.db().config.kdf_config,
        KdfConfig::Argon2id { .. }
    ));
    assert!(matches!(
        Vault::open(&path, Some("错的"), None).unwrap_err(),
        VaultError::WrongKey
    ));
}

#[test]
fn password_and_new_keyfile() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("库.kdbx");
    let kf = dir.path().join("库.keyx");
    create_database_with(&path, PW, Some(&kf), fast()).unwrap();
    assert_eq!(check(&std::fs::read(&kf).unwrap()), Ok(KeyFileKind::XmlV2));
    assert!(Vault::open(&path, Some(PW), Some(&kf)).is_ok());
    assert!(matches!(
        Vault::open(&path, Some(PW), None).unwrap_err(),
        VaultError::WrongKey
    ));

    // A second key file is random, so it does not open the database.
    let path2 = dir.path().join("库2.kdbx");
    let kf2 = dir.path().join("库2.keyx");
    create_database_with(&path2, PW, Some(&kf2), fast()).unwrap();
    assert_ne!(std::fs::read(&kf).unwrap(), std::fs::read(&kf2).unwrap());
    assert!(Vault::open(&path, Some(PW), Some(&kf2)).is_err());
}

#[test]
fn refuses_existing_files_and_empty_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("库.kdbx");
    let kf = dir.path().join("库.keyx");
    std::fs::write(&kf, b"existing").unwrap();
    assert!(create_database_with(&path, PW, Some(&kf), fast()).is_err());
    assert_eq!(std::fs::read(&kf).unwrap(), b"existing");
    assert!(!path.exists());

    std::fs::write(&path, b"existing").unwrap();
    assert!(matches!(
        create_database_with(&path, PW, None, fast()).unwrap_err(),
        VaultError::InvalidInput(_)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"existing");

    let other = dir.path().join("新.kdbx");
    assert!(matches!(
        create_database_with(&other, "", None, fast()).unwrap_err(),
        VaultError::InvalidInput(_)
    ));
}

#[test]
fn failed_create_removes_the_new_keyfile() {
    let dir = tempfile::tempdir().unwrap();
    // The database directory does not exist, so writing the database fails.
    let path = dir.path().join("没有这个目录").join("库.kdbx");
    let kf = dir.path().join("库.keyx");
    assert!(create_database_with(&path, PW, Some(&kf), fast()).is_err());
    assert!(!kf.exists());
}
