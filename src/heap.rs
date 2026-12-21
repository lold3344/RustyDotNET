//! Object heap for the interpreter. Objects: strings, SZ arrays, boxed values,
//! class instances.
//!
//! # No GC
//!
//! The heap only grows: there is no garbage collection and no slot reuse.
//! Combined with the default 10M-instruction budget, a program that allocates
//! in a hot loop will exhaust memory long before the budget. That is an
//! accepted limitation for the target ("simple assemblies"); if long-running
//! workloads become a goal, add a mark-and-sweep pass over `frames` +
//! `statics` roots in the VM.

use crate::error::{Error, Result};
use crate::values::{NULL_REF, ObjRef, Value};

#[derive(Debug)]
pub enum Object {
    Str(String),
    /// SZ array: element kind + elements.
    SzArray(Vec<Value>),
    /// Class instance: (typedef_token of most-derived type, instance fields by layout slot).
    Instance {
        type_token: u32,
        fields: Vec<Value>,
    },
    /// A boxed value type (fields of the struct). `unbox` returns a managed
    /// pointer into `fields` (see `ManagedPtr::ObjectField`), so reads and
    /// writes through that pointer must work on `Boxed` as well.
    Boxed {
        type_token: u32,
        fields: Vec<Value>,
    },
    /// Opaque handle for external types (UnityEngine.*, RuntimeType, …).
    /// `token` is host-assigned identity; `fields` allows the interpreter to
    /// store field state on host-created objects (e.g. after external .ctor).
    Handle {
        token: u32,
        fields: Vec<Value>,
    },
    /// Exception object (message + type token) - also used for uncaught throws.
    Exception {
        type_name: String,
        message: String,
    },
}

impl Object {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Object::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Field storage shared by class instances, boxed value types, and handles.
    pub fn fields(&self) -> Option<&Vec<Value>> {
        match self {
            Object::Instance { fields, .. }
            | Object::Boxed { fields, .. }
            | Object::Handle { fields, .. } => Some(fields),
            _ => None,
        }
    }

    pub fn fields_mut(&mut self) -> Option<&mut Vec<Value>> {
        match self {
            Object::Instance { fields, .. }
            | Object::Boxed { fields, .. }
            | Object::Handle { fields, .. } => Some(fields),
            _ => None,
        }
    }
}

pub struct Heap {
    objects: Vec<Option<Object>>, // index 0 == null
}

impl Default for Heap {
    fn default() -> Self {
        Heap {
            objects: vec![None], // slot 0 is null
        }
    }
}

impl Heap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn alloc(&mut self, obj: Object) -> ObjRef {
        // Saturate rather than wrap a u32 ref in pathological cases; the
        // instruction budget makes 4G objects unreachable in practice.
        let idx = u32::try_from(self.objects.len()).unwrap_or(u32::MAX);
        self.objects.push(Some(obj));
        idx
    }

    pub fn get(&self, r: ObjRef) -> Option<&Object> {
        self.objects.get(r as usize).and_then(|o| o.as_ref())
    }

    pub fn get_mut(&mut self, r: ObjRef) -> Option<&mut Object> {
        self.objects.get_mut(r as usize).and_then(|o| o.as_mut())
    }

    /// Read a field of an `Instance`, `Boxed`, or `Handle` object.
    /// Handle slots beyond the current length read as Null (uninitialized).
    pub fn read_field(&self, r: ObjRef, slot: usize) -> Result<Value> {
        let obj = self
            .get(r)
            .ok_or_else(|| Error::runtime(format!("bad object ref {r}")))?;
        Ok(obj
            .fields()
            .and_then(|f| f.get(slot))
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// Write a field of an `Instance`, `Boxed`, or `Handle` object.
    /// Handle fields grow on demand (external types have no fixed layout).
    pub fn write_field(&mut self, r: ObjRef, slot: usize, v: Value) -> Result<()> {
        let obj = self
            .get_mut(r)
            .ok_or_else(|| Error::runtime(format!("bad object ref {r}")))?;
        let fields = obj
            .fields_mut()
            .ok_or_else(|| Error::runtime("object has no field storage"))?;
        if slot >= fields.len() {
            fields.resize(slot + 1, Value::Null);
        }
        fields[slot] = v;
        Ok(())
    }

    pub fn is_null(r: ObjRef) -> bool {
        r == NULL_REF
    }
}
