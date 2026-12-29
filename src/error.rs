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
    /// Unsupported behavior with a stable operation and method location.
    UnsupportedOperation {
        operation: String,
        assembly: String,
        declaring_type: Option<String>,
        method_name: Option<String>,
        method_rid: Option<u32>,
        opcode: Option<crate::il::Op>,
        il_offset: Option<u32>,
    },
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
    /// Structured unsupported error: the operation being attempted plus the
    /// method/IL location it was reached from, so failures carry stable
    /// machine-readable context instead of only a message.
    pub fn unsupported_operation(
        operation: impl Into<String>,
        assembly: impl Into<String>,
        declaring_type: Option<String>,
        method_name: Option<String>,
        method_rid: Option<u32>,
        opcode: Option<crate::il::Op>,
        il_offset: Option<u32>,
    ) -> Error {
        Error::UnsupportedOperation {
            operation: operation.into(),
            assembly: assembly.into(),
            declaring_type,
            method_name,
            method_rid,
            opcode,
            il_offset,
        }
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
            Error::Unsupported(_) | Error::UnsupportedOperation { .. } => ErrorKind::Unsupported,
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
            Error::UnsupportedOperation {
                operation,
                assembly,
                declaring_type,
                method_name,
                method_rid,
                opcode,
                il_offset,
            } => {
                write!(f, "unsupported operation {operation} in {assembly}")?;
                if let Some(declaring_type) = declaring_type {
                    write!(f, " {declaring_type}")?;
                }
                if let Some(method_name) = method_name {
                    write!(f, "::{method_name}")?;
                }
                if let Some(method_rid) = method_rid {
                    write!(f, " (MethodDef {method_rid})")?;
                }
                if let Some(opcode) = opcode {
                    write!(f, " opcode {opcode:?}")?;
                }
                if let Some(il_offset) = il_offset {
                    write!(f, " at IL_0x{il_offset:04X}")?;
                }
                Ok(())
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_unsupported_error_keeps_kind_exit_code_and_context() {
        let error = Error::unsupported_operation(
            "unsupported CIL",
            "demo",
            Some("Example.Program".into()),
            Some("Run".into()),
            Some(17),
            Some(crate::il::Op::Calli),
            Some(0x2a),
        );
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        assert_eq!(error.exit_code(), 3);
        assert_eq!(
            error.to_string(),
            "unsupported operation unsupported CIL in demo Example.Program::Run (MethodDef 17) opcode Calli at IL_0x002A"
        );
        assert!(matches!(
            error,
            Error::UnsupportedOperation {
                operation,
                assembly,
                declaring_type: Some(declaring_type),
                method_name: Some(method_name),
                method_rid: Some(17),
                opcode: Some(opcode),
                il_offset: Some(0x2a),
            } if operation == "unsupported CIL"
                && assembly == "demo"
                && declaring_type == "Example.Program"
                && method_name == "Run"
                && opcode == crate::il::Op::Calli
        ));
    }
}
