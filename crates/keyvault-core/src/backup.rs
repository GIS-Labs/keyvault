//! Rotating backups taken right before each save.
//!
//! Layout: `<db dir>/.keyvault-backups/<db stem>.<YYYYMMDD-HHMMSS-mmm>.kdbx`. Backups keep the
//! `.kdbx` extension so KeePassXC can open one directly when something goes wrong.

use std::fs;
use std::path::{Path, PathBuf};

use crate::VaultError;

/// Where and how many backups to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPolicy {
    /// Directory name next to the database.
    pub dir_name: String,
    /// Number of most recent backups to keep per database. `0` disables backups.
    pub keep: usize,
}

impl Default for BackupPolicy {
    fn default() -> Self {
        Self {
            dir_name: ".keyvault-backups".into(),
            keep: 10,
        }
    }
}

impl BackupPolicy {
    /// Backup directory for the database at `db`.
    pub fn dir_for(&self, db: &Path) -> PathBuf {
        db.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&self.dir_name)
    }

    /// Copy `db` into the backup directory and drop the oldest backups beyond `keep`.
    /// Returns the new backup path and how many old ones were removed.
    pub fn backup(&self, db: &Path) -> Result<(Option<PathBuf>, usize), VaultError> {
        if self.keep == 0 || !db.exists() {
            return Ok((None, 0));
        }
        let dir = self.dir_for(db);
        fs::create_dir_all(&dir).map_err(|e| VaultError::io(&dir, e))?;
        let stem = stem(db);
        let ts = chrono::Local::now().format("%Y%m%d-%H%M%S-%3f").to_string();
        let mut target = dir.join(format!("{stem}.{ts}.kdbx"));
        let mut n = 1;
        while target.exists() {
            target = dir.join(format!("{stem}.{ts}-{n}.kdbx"));
            n += 1;
        }
        fs::copy(db, &target).map_err(|e| VaultError::io(&target, e))?;
        let removed = self.prune(db)?;
        Ok((Some(target), removed))
    }

    /// Backups of `db`, oldest first.
    pub fn list(&self, db: &Path) -> Result<Vec<PathBuf>, VaultError> {
        let dir = self.dir_for(db);
        if !dir.exists() {
            return Ok(vec![]);
        }
        let stem = stem(db);
        let mut out = vec![];
        for e in fs::read_dir(&dir).map_err(|e| VaultError::io(&dir, e))? {
            let e = e.map_err(|e| VaultError::io(&dir, e))?;
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(key) = backup_key(&name, &stem) {
                if e.path().is_file() {
                    out.push((key, e.path()));
                }
            }
        }
        out.sort();
        Ok(out.into_iter().map(|(_, p)| p).collect())
    }

    fn prune(&self, db: &Path) -> Result<usize, VaultError> {
        let all = self.list(db)?;
        let extra = all.len().saturating_sub(self.keep);
        for p in &all[..extra] {
            fs::remove_file(p).map_err(|e| VaultError::io(p, e))?;
        }
        Ok(extra)
    }
}

fn stem(db: &Path) -> String {
    db.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "database".into())
}

/// `<stem>.<8 digits>-<6 digits>-<3 digits>[-n].kdbx` — only files we created ourselves, so
/// pruning never touches anything else in the directory. Returns the chronological sort key.
fn backup_key(name: &str, stem: &str) -> Option<(String, u32)> {
    let rest = name
        .strip_prefix(stem)?
        .strip_prefix('.')?
        .strip_suffix(".kdbx")?;
    let mut parts = rest.split('-');
    let mut ts = String::new();
    for want in [8, 6, 3] {
        let p = parts.next()?;
        if p.len() != want || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        ts.push_str(p);
    }
    let n = match parts.next() {
        None => 0,
        Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => n.parse().ok()?,
        Some(_) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((ts, n))
}

#[cfg(test)]
fn is_backup_name(name: &str, stem: &str) -> bool {
    backup_key(name, stem).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_names() {
        assert!(is_backup_name("密码.20261231-235959-123.kdbx", "密码"));
        assert!(is_backup_name("a.20261231-235959-123-2.kdbx", "a"));
        assert!(!is_backup_name("a.b.20261231-235959-123.kdbx", "a"));
        assert!(!is_backup_name("a.kdbx", "a"));
        assert!(!is_backup_name("a.20261231-235959.kdbx", "a"));
        assert!(!is_backup_name("a.20261231-235959-123.kdbx.tmp", "a"));
        assert!(
            backup_key("a.20261231-235959-123.kdbx", "a")
                < backup_key("a.20261231-235959-123-1.kdbx", "a")
        );
    }

    #[test]
    fn rotation_keeps_newest() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.kdbx");
        let policy = BackupPolicy {
            keep: 3,
            ..Default::default()
        };
        let bdir = policy.dir_for(&db);
        fs::create_dir_all(&bdir).unwrap();
        // Unrelated files must survive pruning.
        fs::write(bdir.join("other.20260101-000000-000.kdbx"), b"x").unwrap();
        fs::write(bdir.join("notes.txt"), b"x").unwrap();
        for i in 0..5 {
            fs::write(&db, format!("v{i}")).unwrap();
            policy.backup(&db).unwrap();
        }
        let list = policy.list(&db).unwrap();
        assert_eq!(list.len(), 3);
        let contents: Vec<String> = list
            .iter()
            .map(|p| fs::read_to_string(p).unwrap())
            .collect();
        assert_eq!(contents, ["v2", "v3", "v4"]);
        assert!(bdir.join("other.20260101-000000-000.kdbx").exists());
        assert!(bdir.join("notes.txt").exists());
    }

    #[test]
    fn keep_zero_disables() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.kdbx");
        fs::write(&db, "v").unwrap();
        let policy = BackupPolicy {
            keep: 0,
            ..Default::default()
        };
        assert_eq!(policy.backup(&db).unwrap(), (None, 0));
        assert!(!policy.dir_for(&db).exists());
    }
}
