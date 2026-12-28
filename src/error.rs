//! Unified error type for the whole interpreter.

use std::fmt;

/// Machine-readable error code, also used for CLI exit codes / JSON output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Io,
    Malformed,
    Unsupported,
    Runtime,
    ManagedException,
    ResourceLimit,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    /// Malformed PE / metadata / IL. Carries a human readable description.
    Format(String),
    /// The file is valid, but uses a feature the interpreter does not support yet.
    Unsupported(String),
    /// A runtime (managed) level error while executing CIL.
    Runtime(String),
    /// A managed exception was thrown and not caught.
    ManagedException(ManagedExc),
    /// A configured VM resource budget was exceeded.
    ResourceLimit(String),
}

/// Managed exception details used by `ManagedException` so `catch`/throw can
/// distinguish type and message.
#[derive(Debug, Clone)]
pub struct ManagedExc {
    pub type_name: String,
    pub message: String,
}

impl ManagedExc {
    pub fn new(type_name: impl Into<String>, message: impl Into<String>) -> Self {
        ManagedExc {
            type_name: type_name.into(),
            message: message.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn fmt_err(msg: impl Into<String>) -> Error {
        Error::Format(msg.into())
    }
    pub fn unsupported(msg: impl Into<String>) -> Error {
        Error::Unsupported(msg.into())
    }
    pub fn managed(type_name: impl Into<String>, message: impl Into<String>) -> Error {
        Error::ManagedException(ManagedExc::new(type_name, message))
    }
    pub fn runtime(msg: impl Into<String>) -> Error {
        Error::Runtime(msg.into())
    }

    pub fn kind(&self) -> ErrorKind {
        match self {
            Error::Io(_) => ErrorKind::Io,
            Error::Format(_) => ErrorKind::Malformed,
            Error::Unsupported(_) => ErrorKind::Unsupported,
            Error::Runtime(_) => ErrorKind::Runtime,
            Error::ManagedException(_) => ErrorKind::ManagedException,
            Error::ResourceLimit(_) => ErrorKind::ResourceLimit,
        }
    }

    /// Suggested process exit code (stable, agent-consumable).
    ///
    /// Contract: 0 = success (the *process* ran fine; the managed exit code
    /// travels in events/stdout), 2 = engine runtime error, 3 = unsupported
    /// CIL feature, 4 = malformed input, 5 = I/O, 6 = uncaught managed
    /// exception (the program ran and *threw*).
    pub fn exit_code(&self) -> i32 {
        match self.kind() {
            ErrorKind::Io => 5,
            ErrorKind::Malformed => 4,
            ErrorKind::Unsupported => 3,
            ErrorKind::Runtime => 2,
            ErrorKind::ManagedException => 6,
            // Resource exhaustion is an engine runtime failure; preserve the
            // established process exit-code contract.
            ErrorKind::ResourceLimit => 2,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Format(m) => write!(f, "malformed file: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported feature: {m}"),
            Error::Runtime(m) => write!(f, "runtime error: {m}"),
            Error::ManagedException(m) => {
                write!(
                    f,
                    "unhandled managed exception {}: {}",
                    m.type_name, m.message
                )
            }
            Error::ResourceLimit(m) => write!(f, "resource limit exceeded: {m}"),
        }
    }
}

impl std::error::Error for Error {}
