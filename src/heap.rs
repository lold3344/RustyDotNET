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
    max_objects: usize,
    max_alloc_bytes: usize,
    max_string_bytes: usize,
    max_array_elements: usize,
    max_call_objects: usize,
    max_call_alloc_bytes: usize,
    call_allocations: Vec<(usize, usize)>,
    allocated_bytes: usize,
}

impl Default for Heap {
    fn default() -> Self {
        Self::with_limits(1_000_000, 256 * 1024 * 1024)
    }
}

impl Heap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(max_objects: usize, max_alloc_bytes: usize) -> Self {
        Self::with_all_limits(
            max_objects,
            max_alloc_bytes,
            max_alloc_bytes,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        )
    }

    pub fn with_all_limits(
        max_objects: usize,
        max_alloc_bytes: usize,
        max_string_bytes: usize,
        max_array_elements: usize,
        max_call_objects: usize,
        max_call_alloc_bytes: usize,
    ) -> Self {
        Heap {
            objects: vec![None],
            max_objects,
            max_alloc_bytes,
            max_string_bytes,
            max_array_elements,
            max_call_objects,
            max_call_alloc_bytes,
            call_allocations: Vec::new(),
            allocated_bytes: 0,
        }
    }

    pub fn begin_call(&mut self) {
        self.call_allocations.push((0, 0));
    }

    pub fn end_call(&mut self) {
        self.call_allocations.pop();
    }

    fn object_bytes(obj: &Object) -> Result<usize> {
        let payload = match obj {
            Object::Str(s) => Some(s.len()),
            Object::SzArray(v) => v.len().checked_mul(std::mem::size_of::<Value>()),
            Object::Instance { fields, .. }
            | Object::Boxed { fields, .. }
            | Object::Handle { fields, .. } => {
                fields.len().checked_mul(std::mem::size_of::<Value>())
            }
            Object::Exception { type_name, message } => type_name.len().checked_add(message.len()),
        }
        .ok_or_else(|| Error::ResourceLimit("allocation size overflow".into()))?;
        std::mem::size_of::<Object>()
            .checked_add(payload)
            .ok_or_else(|| Error::ResourceLimit("allocation size overflow".into()))
    }

    fn check_growth(&self, bytes: usize) -> Result<()> {
        let next = self
            .allocated_bytes
            .checked_add(bytes)
            .ok_or_else(|| Error::ResourceLimit("allocation byte count overflow".into()))?;
        if next > self.max_alloc_bytes {
            return Err(Error::ResourceLimit(format!(
                "heap allocation budget exceeded ({next} bytes; limit {})",
                self.max_alloc_bytes
            )));
        }
        for &(_, used) in &self.call_allocations {
            let call_bytes = used.checked_add(bytes).ok_or_else(|| {
                Error::ResourceLimit("per-call allocation byte count overflow".into())
            })?;
            if call_bytes > self.max_call_alloc_bytes {
                return Err(Error::ResourceLimit(
                    "per-call allocation budget exceeded".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn check_allocation(&self, bytes: usize) -> Result<()> {
        let next = self
            .allocated_bytes
            .checked_add(bytes)
            .ok_or_else(|| Error::ResourceLimit("allocation byte count overflow".into()))?;
        if next > self.max_alloc_bytes {
            return Err(Error::ResourceLimit(format!(
                "heap allocation budget exceeded ({next} bytes; limit {})",
                self.max_alloc_bytes
            )));
        }
        for &(objects, used) in &self.call_allocations {
            let call_bytes = used.checked_add(bytes).ok_or_else(|| {
                Error::ResourceLimit("per-call allocation byte count overflow".into())
            })?;
            if objects >= self.max_call_objects || call_bytes > self.max_call_alloc_bytes {
                return Err(Error::ResourceLimit(
                    "per-call allocation budget exceeded".into(),
                ));
            }
        }
        Ok(())
    }

    /// Allocate an array after checking its declared length and all active
    /// budgets, before allocating the backing vector.
    pub fn alloc_array_with_len(&mut self, len: usize, value: Value) -> Result<ObjRef> {
        if len > self.max_array_elements {
            return Err(Error::ResourceLimit(format!(
                "array element limit exceeded ({len} > {})",
                self.max_array_elements
            )));
        }
        let bytes = len
            .checked_mul(std::mem::size_of::<Value>())
            .and_then(|payload| std::mem::size_of::<Object>().checked_add(payload))
            .ok_or_else(|| Error::ResourceLimit("allocation size overflow".into()))?;
        self.check_allocation(bytes)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(len)
            .map_err(|_| Error::ResourceLimit("unable to reserve array elements".into()))?;
        values.resize(len, value);
        self.alloc(Object::SzArray(values))
    }

    pub fn alloc(&mut self, obj: Object) -> Result<ObjRef> {
        let count = self.objects.len().saturating_sub(1);
        if count >= self.max_objects {
            return Err(Error::ResourceLimit(format!(
                "heap object budget exceeded (limit {})",
                self.max_objects
            )));
        }
        match &obj {
            Object::Str(s) if s.len() > self.max_string_bytes => {
                return Err(Error::ResourceLimit(format!(
                    "string byte limit exceeded ({} > {})",
                    s.len(),
                    self.max_string_bytes
                )));
            }
            Object::SzArray(v) if v.len() > self.max_array_elements => {
                return Err(Error::ResourceLimit(format!(
                    "array element limit exceeded ({} > {})",
                    v.len(),
                    self.max_array_elements
                )));
            }
            _ => {}
        }
        let bytes = Self::object_bytes(&obj)?;
        self.check_allocation(bytes)?;
        let idx = u32::try_from(self.objects.len())
            .map_err(|_| Error::ResourceLimit("heap reference space exhausted".into()))?;
        self.objects
            .try_reserve(1)
            .map_err(|_| Error::ResourceLimit("unable to reserve heap slot".into()))?;
        self.objects.push(Some(obj));
        self.allocated_bytes += bytes;
        for (objects, used) in &mut self.call_allocations {
            *objects += 1;
            *used += bytes;
        }
        Ok(idx)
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
        let fields_len = self
            .get(r)
            .ok_or_else(|| Error::runtime(format!("bad object ref {r}")))?
            .fields()
            .ok_or_else(|| Error::runtime("object has no field storage"))?
            .len();
        let extra = if slot >= fields_len {
            let new_len = slot
                .checked_add(1)
                .ok_or_else(|| Error::ResourceLimit("field allocation size overflow".into()))?;
            let extra = new_len
                .checked_sub(fields_len)
                .and_then(|n| n.checked_mul(std::mem::size_of::<Value>()))
                .ok_or_else(|| Error::ResourceLimit("field allocation size overflow".into()))?;
            self.check_growth(extra)?;
            extra
        } else {
            0
        };
        let global_after = self
            .allocated_bytes
            .checked_add(extra)
            .ok_or_else(|| Error::ResourceLimit("allocation byte count overflow".into()))?;
        let call_after = self
            .call_allocations
            .iter()
            .map(|&(_, used)| {
                used.checked_add(extra).ok_or_else(|| {
                    Error::ResourceLimit("per-call allocation byte count overflow".into())
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let obj = self
            .get_mut(r)
            .ok_or_else(|| Error::runtime(format!("bad object ref {r}")))?;
        let fields = obj
            .fields_mut()
            .ok_or_else(|| Error::runtime("object has no field storage"))?;
        if slot >= fields.len() {
            let new_len = slot + 1;
            fields
                .try_reserve(new_len - fields.len())
                .map_err(|_| Error::ResourceLimit("unable to reserve object fields".into()))?;
            fields.resize(new_len, Value::Null);
        }
        fields[slot] = v;
        self.allocated_bytes = global_after;
        for ((_, used), next) in self.call_allocations.iter_mut().zip(call_after) {
            *used = next;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    pub fn is_null(r: ObjRef) -> bool {
        r == NULL_REF
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn object_string_array_and_call_budgets_are_enforced_atomically() {
        let mut h = Heap::with_all_limits(2, 4096, 4, 3, 1, 128);
        let first = h.alloc(Object::Str("four".into())).unwrap();
        let before = h.allocated_bytes();
        assert!(matches!(
            h.alloc(Object::Str("five!".into())),
            Err(Error::ResourceLimit(_))
        ));
        assert_eq!(h.allocated_bytes(), before);
        assert!(matches!(
            h.alloc(Object::SzArray(vec![Value::Null; 4])),
            Err(Error::ResourceLimit(_))
        ));
        assert_eq!(h.allocated_bytes(), before);
        assert!(h.get(first).is_some());
        h.begin_call();
        h.alloc(Object::SzArray(vec![])).unwrap();
        let count = h.objects.len();
        assert!(matches!(
            h.alloc(Object::Str("x".into())),
            Err(Error::ResourceLimit(_))
        ));
        assert_eq!(h.objects.len(), count);
        h.end_call();
    }

    #[test]
    fn zero_and_exact_allocation_budgets_are_enforced() {
        let object_bytes = std::mem::size_of::<Object>() + 3;
        let mut zero_objects = Heap::with_limits(0, usize::MAX);
        assert!(matches!(
            zero_objects.alloc(Object::Str("x".into())),
            Err(Error::ResourceLimit(_))
        ));

        let mut zero_bytes = Heap::with_limits(1, 0);
        assert!(matches!(
            zero_bytes.alloc(Object::Str(String::new())),
            Err(Error::ResourceLimit(_))
        ));

        let mut exact = Heap::with_limits(1, object_bytes);
        exact.alloc(Object::Str("abc".into())).unwrap();
        assert_eq!(exact.allocated_bytes(), object_bytes);
        assert!(matches!(
            exact.alloc(Object::Str(String::new())),
            Err(Error::ResourceLimit(_))
        ));
    }

    #[test]
    fn per_call_object_and_byte_limits_are_independent() {
        let mut object_limited = Heap::with_all_limits(8, 4096, 4096, 16, 1, 4096);
        object_limited.begin_call();
        object_limited.alloc(Object::Str(String::new())).unwrap();
        assert!(matches!(
            object_limited.alloc(Object::Str(String::new())),
            Err(Error::ResourceLimit(_))
        ));

        let mut byte_limited = Heap::with_all_limits(8, 4096, 4096, 16, 8, 1);
        byte_limited.begin_call();
        assert!(matches!(
            byte_limited.alloc(Object::Str(String::new())),
            Err(Error::ResourceLimit(_))
        ));
    }

    #[test]
    fn field_growth_obeys_global_and_per_call_budgets_atomically() {
        let mut h = Heap::with_all_limits(4, 4096, 4096, 16, 4, 16);
        let obj = h
            .alloc(Object::Handle {
                token: 1,
                fields: vec![],
            })
            .unwrap();
        let before = h.allocated_bytes();
        h.begin_call();
        assert!(matches!(
            h.write_field(obj, 1, Value::I4(7)),
            Err(Error::ResourceLimit(_))
        ));
        assert_eq!(h.allocated_bytes(), before);
        assert_eq!(h.read_field(obj, 0).unwrap(), Value::Null);
        assert_eq!(h.read_field(obj, 1).unwrap(), Value::Null);
        h.end_call();
        h.write_field(obj, 1, Value::I4(7)).unwrap();
        assert_eq!(h.read_field(obj, 1).unwrap(), Value::I4(7));
        assert_eq!(
            h.allocated_bytes(),
            before + 2 * std::mem::size_of::<Value>()
        );
    }

    #[test]
    fn oversized_array_is_rejected_without_mutation_before_reserving_elements() {
        let mut h = Heap::with_all_limits(10, usize::MAX, usize::MAX, usize::MAX, 10, usize::MAX);
        let before_objects = h.objects.len();
        let before_bytes = h.allocated_bytes();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.alloc_array_with_len(usize::MAX, Value::Null)
        }));
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), Err(Error::ResourceLimit(_))));
        assert_eq!(h.objects.len(), before_objects);
        assert_eq!(h.allocated_bytes(), before_bytes);
    }

    #[test]
    fn cumulative_per_call_byte_limit_rejects_after_success_without_mutation() {
        let one = std::mem::size_of::<Object>() + 3;
        let mut h = Heap::with_all_limits(4, 4096, 4096, 16, 4, one + 1);
        h.begin_call();
        h.alloc(Object::Str("abc".into())).unwrap();
        let before_objects = h.objects.len();
        let before_bytes = h.allocated_bytes();
        assert!(matches!(
            h.alloc(Object::Str("xy".into())),
            Err(Error::ResourceLimit(_))
        ));
        assert_eq!(h.objects.len(), before_objects);
        assert_eq!(h.allocated_bytes(), before_bytes);
    }
}
