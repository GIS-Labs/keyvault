//! Creating a new database with KeePassXC's defaults.
//!
//! Format and crypto are keepass-rs's: KDBX 4, AES-256, ChaCha20 inner stream, Argon2id.
//! A new key file is a KeePassXC-style XML v2 `.keyx` holding 32 random bytes from the OS.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::Database;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{keyfile, make_key, Vault, VaultError};

/// Groups every new database starts with.
pub const DEFAULT_GROUPS: [&str; 4] = ["服务器", "Git", "网站", "SSH 密钥"];

/// Argon2 memory KeePassXC uses for new databases (64 MiB).
pub const ARGON2_MEMORY: u64 = 64 * 1024 * 1024;
/// Argon2 iterations for new databases (about a second on a current PC with 64 MiB).
pub const ARGON2_ITERATIONS: u64 = 10;

/// Encryption settings for a new database: KDBX 4, AES-256, ChaCha20, Argon2id with
/// KeePassXC's memory size and one lane per CPU thread (as KeePassXC does, capped at 16).
pub fn default_config() -> DatabaseConfig {
    let parallelism = std::thread::available_parallelism()
        .map_or(2, |n| n.get() as u32)
        .clamp(1, 16);
    let mut cfg = DatabaseConfig::default();
    cfg.kdf_config = KdfConfig::Argon2id {
        iterations: ARGON2_ITERATIONS,
        memory: ARGON2_MEMORY,
        parallelism,
        version: argon2::Version::Version13,
    };
    cfg
}

/// Create a new database at `path` protected by `password` and, if `new_keyfile` is given, a
/// newly generated `.keyx` key file written there. Neither file may exist yet. The root group
/// is named after the file and holds [`DEFAULT_GROUPS`].
pub fn create_database(
    path: &Path,
    password: &str,
    new_keyfile: Option<&Path>,
) -> Result<Vault, VaultError> {
    create_database_with(path, password, new_keyfile, default_config())
}

/// [`create_database`] with explicit encryption settings (tests use a fast KDF).
pub fn create_database_with(
    path: &Path,
    password: &str,
    new_keyfile: Option<&Path>,
    config: DatabaseConfig,
) -> Result<Vault, VaultError> {
    if password.is_empty() {
        return Err(VaultError::InvalidInput("主密码不能为空".into()));
    }
    if path.exists() {
        return Err(VaultError::InvalidInput(format!(
            "文件已存在：{}",
            path.display()
        )));
    }
    if let Some(kf) = new_keyfile {
        if kf == path {
            return Err(VaultError::InvalidInput(
                "密钥文件和数据库不能是同一个文件".into(),
            ));
        }
        write_new_keyfile(kf)?;
    }
    let result = (|| {
        let key = make_key(Some(password), new_keyfile)?;
        let mut db = Database::with_config(config);
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "密码库".into());
        db.meta.database_name = Some(name.clone());
        db.root_mut().edit(|g| g.name = name);
        for g in DEFAULT_GROUPS {
            db.root_mut().add_group().edit(|n| n.name = g.to_string());
        }
        Vault::create(path, db, key)
    })();
    if result.is_err() {
        // Do not leave a key file behind for a database that was not created.
        if let Some(kf) = new_keyfile {
            let _ = fs::remove_file(kf);
        }
    }
    result
}

/// Write a new `.keyx` with 32 random bytes. Fails if the file exists.
fn write_new_keyfile(path: &Path) -> Result<(), VaultError> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut key[..]);
    let xml = Zeroizing::new(keyfile::make_keyx(&key));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| VaultError::io(path, e))?;
    f.write_all(xml.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| VaultError::io(path, e))
}
