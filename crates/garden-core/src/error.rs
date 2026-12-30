use std::fmt;
use std::io;

use crate::localization::tr;

/// Unified error type for Garden Launcher core operations.
#[derive(Debug)]
pub enum GardenError {
    Io(io::Error),
    InvalidPath(String),
    InvalidFormat(String),
    Archive(String),
    Json(String),
    Xml(String),
    History(String),
    Harmony(String),
    Network(String),
}

pub type Result<T> = std::result::Result<T, GardenError>;

impl GardenError {
    pub fn bilingual(en: &str, vi: &str) -> Self {
        Self::InvalidFormat(tr(en, vi).to_string())
    }
}

impl fmt::Display for GardenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GardenError::Io(e) => write!(f, "I/O error: {e}"),
            GardenError::InvalidPath(s) => write!(f, "Invalid path: {s}"),
            GardenError::InvalidFormat(s) => write!(f, "{s}"),
            GardenError::Archive(s) => write!(f, "Archive error: {s}"),
            GardenError::Json(s) => write!(f, "JSON error: {s}"),
            GardenError::Xml(s) => write!(f, "XML error: {s}"),
            GardenError::History(s) => write!(f, "{s}"),
            GardenError::Harmony(s) => write!(f, "Harmony error: {s}"),
            GardenError::Network(s) => write!(f, "Network error: {s}"),
        }
    }
}

impl std::error::Error for GardenError {}

impl From<io::Error> for GardenError {
    fn from(value: io::Error) -> Self {
        GardenError::Io(value)
    }
}
