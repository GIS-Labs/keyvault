//! keyvault data layer.
//!
//! Encryption and the KDBX file format are delegated to [`keepass`] (keepass-rs, pinned).
//! This crate adds what a desktop password manager needs around it:
//!
//! * unlocking with a master password and/or a key file, including the `.keyx` (XML v2)
//!   checksum check that keepass-rs skips ([`keyfile`]);
//! * safe saving: serialize, decrypt the result again to verify it, back up the current
//!   file, write a temporary file next to the database and atomically replace it ([`Vault::save`]);
//! * detection of changes made by other programs (for example KeePassXC) so they are never
//!   silently overwritten ([`Vault::disk_state`]);
//! * rotating backups in `.keyvault-backups` next to the database ([`backup`]);
//! * a read/write API over groups, entries, custom fields, attachments and history that keeps
//!   history like KeePassXC ([`model`]);
//! * SSH keys stored in entries the KeePassXC way, with `KeeAgent.settings` ([`ssh`]), and a
//!   client for the Windows OpenSSH agent ([`agent`]);
//! * a password generator on the operating system's CSPRNG ([`generator`]).

pub mod agent;
pub mod backup;
pub mod create;
mod error;
pub mod generator;
pub mod keyfile;
pub mod model;
pub mod ssh;
mod vault;

pub use backup::BackupPolicy;
pub use create::{create_database, DEFAULT_GROUPS};
pub use error::VaultError;
pub use generator::{generate_password, GeneratorError, PasswordOptions};
pub use keepass;
pub use model::{
    parse_reference, title_reference, AttachmentInfo, CustomField, DeleteOutcome, EntryDetail,
    EntryDraft, EntryId, EntrySummary, GroupId, GroupNode, TEMPLATE_KEY,
};
pub use ssh_key;
pub use vault::{make_key, DiskState, SaveReport, Vault};

/// keepass-rs can only write KDBX 4.1. KeePassXC reads it from version 2.7 on.
pub const WRITE_FORMAT: &str = "KDBX 4.1";
