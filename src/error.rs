//! One error type for the whole binary: no `anyhow`, no strings lost in a stack of `Box<dyn Error>`.

use std::fmt;

/// Everything that can go wrong and be explained to a human in one line.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Json(serde_json::Error),
    /// A usage or data problem that is already phrased for the user.
    Message(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Json(e) => write!(f, "invalid image JSON: {e}"),
            Error::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Json(e) => Some(e),
            Error::Message(_) => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e)
    }
}

/// A message error, without the `Error::Message(...)` noise at the call site.
pub fn msg<T>(text: impl Into<String>) -> Result<T> {
    Err(Error::Message(text.into()))
}

pub type Result<T> = std::result::Result<T, Error>;
