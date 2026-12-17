//! rustydotnet — an experimental .NET (CLR/CIL) interpreter written in pure
//! Rust against ECMA-335. It runs the entry point of *simple* assemblies
//! (arithmetic, strings, arrays, basic classes) via internal calls for
//! System.Console/Math/String/Environment, and can disassemble and inspect
//! any managed PE. It is not a CLR: no GC, no JIT, no generics instantiations,
//! no P/Invoke, no EH handling during execution.

pub mod assembly;
pub mod b_cursor;
pub mod error;
pub mod events;
pub mod heap;
pub mod icall;
pub mod il;
pub mod interp;
pub mod md_tables;
pub mod metadata;
pub mod pe;
pub mod signature;
pub mod values;

pub use error::{Error, ErrorKind, ManagedExc, Result};
