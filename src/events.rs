//! Structured execution events — the agent-consumable output of a run.
//! Serialization lives in the CLI/MCP layer; the core only produces data.

use crate::error::Error;

#[derive(Debug, Clone)]
pub enum Event {
    /// Anything written to managed stdout (Console.Write etc.).
    Stdout { text: String },
    /// Managed stderr.
    Stderr { text: String },
    /// Instruction trace (only when tracing enabled).
    Trace {
        il_offset: u32,
        op: String,
        operand: String,
        stack_depth: usize,
        /// Formatted top-of-stack value after executing the instruction,
        /// when cheap to compute. `None` for empty stacks.
        stack_top: Option<String>,
        /// MethodDef rid of the frame that executed this instruction —
        /// lets the CLI print the method name without a second lookup.
        method_rid: u32,
    },
    /// A managed exception propagated out of the entry point.
    Exception { type_name: String, message: String },
    /// Execution finished.
    Exit { code: i32 },
    /// Engine-level error (malformed/unsupported/runtime).
    EngineError { kind: String, message: String },
}

#[derive(Default)]
pub struct EventLog {
    pub events: Vec<Event>,
}

impl EventLog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(&mut self, e: Event) {
        self.events.push(e);
    }
    pub fn stdout_text(&self) -> String {
        let mut s = String::new();
        for e in &self.events {
            if let Event::Stdout { text } = e {
                s.push_str(text);
            }
        }
        s
    }
}

impl Error {
    /// Conversion used by the frontends.
    pub fn to_event(&self) -> Event {
        match self {
            Error::ManagedException(m) => Event::Exception {
                type_name: m.type_name.clone(),
                message: m.message.clone(),
            },
            other => Event::EngineError {
                kind: format!("{:?}", other.kind()),
                message: other.to_string(),
            },
        }
    }
}
