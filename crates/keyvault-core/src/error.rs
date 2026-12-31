use std::io;
use std::path::PathBuf;

use crate::keyfile::KeyFileError;

/// Errors of the data layer. Messages are Chinese because they are shown in the UI as-is.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    #[error("读写文件失败（{path}）：{source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("至少需要主密码或密钥文件之一")]
    NoCredentials,

    #[error("密钥文件无效：{0}")]
    KeyFile(#[from] KeyFileError),

    #[error("主密码或密钥文件不正确")]
    WrongKey,

    #[error("无法打开数据库：{0}")]
    Open(#[source] keepass::error::DatabaseOpenError),

    #[error("不支持保存这个版本的数据库：{0}")]
    Unsupported(String),

    #[error("保存失败：{0}")]
    Save(#[source] keepass::error::DatabaseSaveError),

    #[error("保存结果校验失败，原文件未改动：{0}")]
    Verify(String),

    #[error("数据库文件已被其他程序修改，请先重新加载，避免覆盖对方的改动")]
    ExternalChange,

    #[error("数据库文件已被移动或删除")]
    FileMissing,

    #[error("找不到这个分组，可能已被删除")]
    GroupNotFound,

    #[error("找不到这个条目，可能已被删除")]
    EntryNotFound,

    #[error("找不到附件「{0}」")]
    AttachmentNotFound(String),

    #[error("{0}")]
    InvalidInput(String),
}

impl VaultError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        VaultError::Io {
            path: path.into(),
            source,
        }
    }
}

impl From<keepass::error::DatabaseOpenError> for VaultError {
    fn from(e: keepass::error::DatabaseOpenError) -> Self {
        use keepass::error::{DatabaseKeyError, DatabaseOpenError};
        match e {
            DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => VaultError::WrongKey,
            other => VaultError::Open(other),
        }
    }
}
