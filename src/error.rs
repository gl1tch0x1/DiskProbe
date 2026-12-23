use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("ATA pass-through failed: {0}")]
    Ata(String),

    #[error("ATA device returned an unexpected status: {0}")]
    AtaStatus(String),

    #[error("NVMe admin command failed: {0}")]
    Nvme(String),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("permission denied: {0}")]
    Permission(String),

    #[error("{0}")]
    Cancelled(String),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
