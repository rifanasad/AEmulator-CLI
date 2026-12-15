//! One error type whose display text is always suitable for a user or CI log.

use std::fmt::{Display, Formatter};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self(format!("host I/O failed: {value}"))
    }
}

impl<T> From<std::sync::PoisonError<T>> for Error {
    fn from(_: std::sync::PoisonError<T>) -> Self {
        Self::new("an emulator state lock was poisoned; restart the machine")
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn bail<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::new(message))
}
