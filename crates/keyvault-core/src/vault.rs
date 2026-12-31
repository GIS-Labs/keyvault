use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use keepass::{Database, DatabaseKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{keyfile, BackupPolicy, VaultError};

/// An unlocked database bound to its file.
///
/// The unlocked key is kept (keepass-rs zeroizes it on drop) so the database can be saved
/// and reloaded without asking for the master password again. Locking = dropping the `Vault`.
pub struct Vault {
    path: PathBuf,
    db: Database,
    key: DatabaseKey,
    /// SHA-256 of the file content as last read or written by us.
    disk_hash: [u8; 32],
    /// Format version of the file as opened (e.g. "KDBX 4.0"); saving always writes 4.1.
    opened_version: String,
    backup: BackupPolicy,
}

/// Result of comparing the file on disk with what we last read or wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskState {
    Unchanged,
    /// Another program saved the file since we read or wrote it.
    Modified,
    /// The file was moved or deleted.
    Missing,
}

/// What a successful save did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveReport {
    /// Backup of the previous file content, if backups are enabled and the file existed.
    pub backup: Option<PathBuf>,
    /// Old backups removed by rotation.
    pub pruned: usize,
    /// Size of the written file.
    pub bytes: usize,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("opened_version", &self.opened_version)
            .finish_non_exhaustive()
    }
}

/// Build the composite key. An empty password is a real (empty) password factor, as in
/// KeePass; pass `None` for "no password". The key file content is checked first
/// (see [`keyfile::check`]).
pub fn make_key(password: Option<&str>, keyfile: Option<&Path>) -> Result<DatabaseKey, VaultError> {
    if password.is_none() && keyfile.is_none() {
        return Err(VaultError::NoCredentials);
    }
    let mut key = DatabaseKey::new();
    if let Some(pw) = password {
        key = key.with_password(pw);
    }
    if let Some(kf) = keyfile {
        let data = Zeroizing::new(fs::read(kf).map_err(|e| VaultError::io(kf, e))?);
        keyfile::check(&data)?;
        key = key
            .with_keyfile(&mut &data[..])
            .map_err(|e| VaultError::io(kf, e))?;
    }
    Ok(key)
}

impl Vault {
    /// Open and unlock an existing database.
    pub fn open(
        path: impl AsRef<Path>,
        password: Option<&str>,
        keyfile: Option<&Path>,
    ) -> Result<Self, VaultError> {
        let key = make_key(password, keyfile)?;
        Self::open_with_key(path, key)
    }

    /// Open with an already built key (see [`make_key`]).
    pub fn open_with_key(path: impl AsRef<Path>, key: DatabaseKey) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        let data = read(&path)?;
        let db = Database::parse(&data, key.clone())?;
        Ok(Self {
            disk_hash: sha256(&data),
            opened_version: db.config.version.to_string(),
            path,
            db,
            key,
            backup: BackupPolicy::default(),
        })
    }

    /// Create a new database file. Fails if `path` already exists.
    pub fn create(
        path: impl AsRef<Path>,
        db: Database,
        key: DatabaseKey,
    ) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(VaultError::io(
                &path,
                std::io::Error::new(std::io::ErrorKind::AlreadyExists, "文件已存在"),
            ));
        }
        let mut v = Self {
            opened_version: db.config.version.to_string(),
            path,
            db,
            key,
            disk_hash: [0; 32],
            backup: BackupPolicy::default(),
        };
        v.write(false)?;
        Ok(v)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Mutable access for edits. Use `EntryMut::edit_tracking` for user edits so the previous
    /// version is kept in the entry's history, like KeePassXC does.
    pub fn db_mut(&mut self) -> &mut Database {
        &mut self.db
    }

    /// Format version of the file when it was opened (e.g. `KDBX 4.0`).
    pub fn opened_version(&self) -> &str {
        &self.opened_version
    }

    pub fn backup_policy(&self) -> &BackupPolicy {
        &self.backup
    }

    pub fn set_backup_policy(&mut self, policy: BackupPolicy) {
        self.backup = policy;
    }

    /// Compare the file on disk with what we last read or wrote. Cheap enough to call before
    /// every save and periodically from the UI (databases are small; the file is hashed).
    pub fn disk_state(&self) -> Result<DiskState, VaultError> {
        match fs::read(&self.path) {
            Ok(data) if sha256(&data) == self.disk_hash => Ok(DiskState::Unchanged),
            Ok(_) => Ok(DiskState::Modified),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DiskState::Missing),
            Err(e) => Err(VaultError::io(&self.path, e)),
        }
    }

    /// Re-read the file from disk with the same key, discarding unsaved in-memory changes.
    pub fn reload(&mut self) -> Result<(), VaultError> {
        let data = read(&self.path)?;
        let db = Database::parse(&data, self.key.clone())?;
        self.db = db;
        self.disk_hash = sha256(&data);
        self.opened_version = self.db.config.version.to_string();
        Ok(())
    }

    /// Save safely. Refuses with [`VaultError::ExternalChange`] / [`VaultError::FileMissing`]
    /// when the file was changed by another program since we read it; the UI then offers
    /// "reload" or, after explicit confirmation, [`Vault::save_overwrite`].
    pub fn save(&mut self) -> Result<SaveReport, VaultError> {
        match self.disk_state()? {
            DiskState::Unchanged => {}
            DiskState::Modified => return Err(VaultError::ExternalChange),
            DiskState::Missing => return Err(VaultError::FileMissing),
        }
        self.write(true)
    }

    /// Save even though the file was changed or removed externally (the changed file is still
    /// backed up first, so the other program's version is not lost).
    pub fn save_overwrite(&mut self) -> Result<SaveReport, VaultError> {
        self.write(true)
    }

    /// Steps: serialize -> decrypt the bytes again and compare -> back up the current file ->
    /// write a temp file in the same directory, flush to disk -> atomically replace.
    /// Any failure before the final rename leaves the original file untouched.
    fn write(&mut self, backup: bool) -> Result<SaveReport, VaultError> {
        self.db
            .upgrade()
            .map_err(|e| VaultError::Unsupported(e.to_string()))?;
        let mut buf = Vec::new();
        self.db
            .save(&mut buf, self.key.clone())
            .map_err(VaultError::Save)?;
        self.verify(&buf)?;

        let (backup, pruned) = if backup {
            self.backup.backup(&self.path)?
        } else {
            (None, 0)
        };

        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut tmp = tempfile::Builder::new()
            .prefix(&format!(".{name}."))
            .suffix(".tmp")
            .tempfile_in(&dir)
            .map_err(|e| VaultError::io(&dir, e))?;
        tmp.write_all(&buf)
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|e| VaultError::io(tmp.path(), e))?;
        // On Windows this is MoveFileExW(MOVEFILE_REPLACE_EXISTING): readers see either the
        // old or the new file, never a partial one.
        tmp.persist(&self.path)
            .map_err(|e| VaultError::io(&self.path, e.error))?;

        self.disk_hash = sha256(&buf);
        Ok(SaveReport {
            backup,
            pruned,
            bytes: buf.len(),
        })
    }

    /// The serialized bytes must decrypt with our key and contain the same groups, entries
    /// and attachments as the in-memory database.
    fn verify(&self, buf: &[u8]) -> Result<(), VaultError> {
        let back = Database::parse(buf, self.key.clone())
            .map_err(|e| VaultError::Verify(format!("无法重新解密：{e}")))?;
        let a = counts(&self.db);
        let b = counts(&back);
        if a != b {
            return Err(VaultError::Verify(format!(
                "内容数量不一致（分组/条目/附件）：内存 {a:?}，文件 {b:?}"
            )));
        }
        Ok(())
    }
}

fn counts(db: &Database) -> (usize, usize, usize) {
    (db.num_groups(), db.num_entries(), db.num_attachments())
}

fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    match fs::read(path) {
        Ok(d) => Ok(Zeroizing::new(d)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::FileMissing),
        Err(e) => Err(VaultError::io(path, e)),
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
