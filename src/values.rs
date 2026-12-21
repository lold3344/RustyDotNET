//! Runtime values on the evaluation stack / locals / args.

use crate::error::{Error, Result};

/// Object reference: index into the runtime object heap.
pub type ObjRef = u32;

pub const NULL_REF: ObjRef = 0;

/// A live runtime value. Numeric kinds mirror CIL's eval-stack types.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    I4(i32),
    I8(i64),
    R4(f32),
    R8(f64),
    /// Native int / unmanaged pointer / managed pointer-by-value.
    NativeInt(i64),
    /// Reference to heap object (string, array, class instance…).
    Ref(ObjRef),
    /// Managed pointer (by-ref) — represented as (object, slot) or raw addr.
    ByRef(ManagedPtr),
    /// Boxed/inline value type contents: field values of the struct.
    ValueType(Vec<Value>),
    /// A loaded `ldtoken` result (we track the token itself).
    RuntimeHandle(u32),
    /// Null reference.
    Null,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ManagedPtr {
    /// Pointer into an object's field slot (works for both `Instance` and
    /// `Boxed` — `unbox` hands out exactly this kind of pointer).
    ObjectField {
        obj: ObjRef,
        field: usize,
    },
    /// Pointer into an array element.
    ArrayElem {
        obj: ObjRef,
        index: usize,
    },
    /// Pointer to a local variable of a frame (frame depth, slot).
    Local {
        frame: usize,
        slot: usize,
    },
    /// Pointer to an argument of a frame.
    Arg {
        frame: usize,
        slot: usize,
    },
    /// Pointer to a static field storage slot.
    Static(StaticSlot),
    Raw(i64),
}

/// Index of a static field in the VM's flat statics storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StaticSlot(pub usize);

/// A managed pointer restricted to locations the VM keeps alive in its own
/// structures (frames, statics) — as opposed to the heap. The interpreter
/// never moves objects, so these stay valid for the frame's lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapPtr {
    Local { frame: usize, slot: usize },
    Arg { frame: usize, slot: usize },
    Static(StaticSlot),
}

impl Value {
    pub fn as_i4(&self) -> Result<i32> {
        match self {
            Value::I4(v) => Ok(*v),
            Value::NativeInt(v) => Ok(*v as i32),
            Value::ByRef(_) => Err(Error::runtime("cannot use byref as i32")),
            other => Err(Error::runtime(format!("expected i4, got {other:?}"))),
        }
    }
    pub fn as_i8(&self) -> Result<i64> {
        match self {
            Value::I8(v) => Ok(*v),
            Value::I4(v) => Ok(*v as i64),
            Value::NativeInt(v) => Ok(*v),
            other => Err(Error::runtime(format!("expected i8, got {other:?}"))),
        }
    }
    pub fn as_native(&self) -> Result<i64> {
        match self {
            Value::NativeInt(v) => Ok(*v),
            Value::I4(v) => Ok(*v as i64),
            Value::I8(v) => Ok(*v),
            other => Err(Error::runtime(format!(
                "expected native int, got {other:?}"
            ))),
        }
    }
    pub fn as_f64(&self) -> Result<f64> {
        match self {
            Value::R8(v) => Ok(*v),
            Value::R4(v) => Ok(*v as f64),
            Value::I4(v) => Ok(*v as f64),
            Value::I8(v) => Ok(*v as f64),
            other => Err(Error::runtime(format!("expected float, got {other:?}"))),
        }
    }
    pub fn as_ref(&self) -> Result<ObjRef> {
        match self {
            Value::Ref(r) => Ok(*r),
            Value::Null => Ok(NULL_REF),
            other => Err(Error::runtime(format!(
                "expected object ref, got {other:?}"
            ))),
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub fn truthy(&self) -> Result<bool> {
        Ok(match self {
            Value::I4(v) => *v != 0,
            Value::I8(v) => *v != 0,
            Value::NativeInt(v) => *v != 0,
            Value::Null => false,
            Value::Ref(_) => true,
            other => return Err(Error::runtime(format!("bad branch condition {other:?}"))),
        })
    }

    /// Zero value for locals init / array creation.
    pub fn zero_i4() -> Value {
        Value::I4(0)
    }

    /// Compare for CIL comparison opcodes. Numbers compare numerically
    /// (with cross-kind promotion), refs compare by identity, null == null.
    pub fn partial_cmp(&self, other: &Value) -> Option<std::cmp::Ordering> {
        use Value::*;
        Some(match (self, other) {
            (I4(a), I4(b)) => a.cmp(b),
            (I4(a), NativeInt(b)) => (*a as i64).cmp(b),
            (NativeInt(a), I4(b)) => a.cmp(&(*b as i64)),
            (NativeInt(a), NativeInt(b)) => a.cmp(b),
            (I8(a), I8(b)) => a.cmp(b),
            (I8(a), I4(b)) => a.cmp(&(*b as i64)),
            (I4(a), I8(b)) => (*a as i64).cmp(b),
            (I8(a), NativeInt(b)) => a.cmp(b),
            (NativeInt(a), I8(b)) => a.cmp(b),
            (R4(a), R4(b)) => a.partial_cmp(b)?,
            (R8(a), R8(b)) => a.partial_cmp(b)?,
            (R4(a), R8(b)) => (*a as f64).partial_cmp(b)?,
            (R8(a), R4(b)) => a.partial_cmp(&(*b as f64))?,
            (I4(a), R8(b)) => (*a as f64).partial_cmp(b)?,
            (NativeInt(a), R8(b)) => (*a as f64).partial_cmp(b)?,
            (R8(a), I4(b)) => a.partial_cmp(&(*b as f64))?,
            (R8(a), NativeInt(b)) => a.partial_cmp(&(*b as f64))?,
            (I8(a), R8(b)) => (*a as f64).partial_cmp(b)?,
            (R8(a), I8(b)) => a.partial_cmp(&(*b as f64))?,
            (I4(a), R4(b)) => (*a as f32).partial_cmp(b)?,
            (R4(a), I4(b)) => a.partial_cmp(&(*b as f32))?,
            (Null, Null) => std::cmp::Ordering::Equal,
            (Ref(a), Ref(b)) => a.cmp(b),
            _ => return None,
        })
    }

    fn int_pair(&self, other: &Value) -> Option<(i64, i64)> {
        use Value::*;
        Some(match (self, other) {
            (I4(a), I4(b)) => (*a as i64, *b as i64),
            (I8(a), I8(b)) => (*a, *b),
            (I4(a), I8(b)) => (*a as i64, *b),
            (I8(a), I4(b)) => (*a, *b as i64),
            (NativeInt(a), NativeInt(b)) => (*a, *b),
            (I4(a), NativeInt(b)) => (*a as i64, *b),
            (NativeInt(a), I4(b)) => (*a, *b as i64),
            (I8(a), NativeInt(b)) => (*a, *b),
            (NativeInt(a), I8(b)) => (*a, *b),
            _ => return None,
        })
    }

    fn float_pair(&self, other: &Value) -> Option<(f64, f64)> {
        use Value::*;
        Some(match (self, other) {
            (R4(a), R4(b)) => (*a as f64, *b as f64),
            (R8(a), R8(b)) => (*a, *b),
            (R4(a), R8(b)) => (*a as f64, *b),
            (R8(a), R4(b)) => (*a, *b as f64),
            _ => return None,
        })
    }

    /// Homogenize two numeric values to a common kind: integers stay integers,
    /// any float makes both f64.
    fn numeric_pair(&self, other: &Value) -> Result<NumPair> {
        if let Some(p) = self.int_pair(other) {
            return Ok(NumPair::Ints(p.0, p.1));
        }
        if let Some(p) = self.float_pair(other) {
            return Ok(NumPair::Floats(p.0, p.1));
        }
        // int × float promotion
        use Value::*;
        match (self, other) {
            (I4(_) | I8(_) | NativeInt(_), R4(_) | R8(_)) => {
                let a = self.as_i8()?;
                let b = other.as_f64()?;
                Ok(NumPair::Floats(a as f64, b))
            }
            (R4(_) | R8(_), I4(_) | I8(_) | NativeInt(_)) => {
                let a = self.as_f64()?;
                let b = other.as_i8()?;
                Ok(NumPair::Floats(a, b as f64))
            }
            _ => Err(Error::runtime(format!(
                "arithmetic on non-numeric operands: {self:?}, {other:?}"
            ))),
        }
    }

    fn int_result(&self, other: &Value, v: i64) -> Value {
        // Result kind follows CIL: int32-ish if both operands were 32-bit,
        // int64 if either was 64-bit, native if either was native.
        use Value::*;
        match (self, other) {
            (I8(_), _) | (_, I8(_)) => I8(v),
            (NativeInt(_), _) | (_, NativeInt(_)) => NativeInt(v),
            _ => I4(v as i32),
        }
    }

    fn float_result(&self, other: &Value, v: f64) -> Value {
        use Value::*;
        match (self, other) {
            (R4(_), R4(_)) => R4(v as f32),
            _ => R8(v),
        }
    }

    /// CIL `add`. Named for the CIL opcode, not `std::ops::Add`; the operator
    /// traits are intentionally not implemented because promotion/overflow
    /// rules differ from Rust's.
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.numeric_pair(&other)? {
            NumPair::Ints(a, b) => Ok(kind_a.int_result(&other, a.wrapping_add(b))),
            NumPair::Floats(a, b) => Ok(kind_a.float_result(&other, a + b)),
        }
    }
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.numeric_pair(&other)? {
            NumPair::Ints(a, b) => Ok(kind_a.int_result(&other, a.wrapping_sub(b))),
            NumPair::Floats(a, b) => Ok(kind_a.float_result(&other, a - b)),
        }
    }
    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.numeric_pair(&other)? {
            NumPair::Ints(a, b) => Ok(kind_a.int_result(&other, a.wrapping_mul(b))),
            NumPair::Floats(a, b) => Ok(kind_a.float_result(&other, a * b)),
        }
    }
    #[allow(clippy::should_implement_trait)]
    pub fn div(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.numeric_pair(&other)? {
            NumPair::Ints(a, b) => {
                if b == 0 {
                    return Err(Error::managed(
                        "System.DivideByZeroException",
                        "attempted to divide by zero",
                    ));
                }
                if a == i64::MIN && b == -1 {
                    return Err(Error::managed(
                        "System.OverflowException",
                        "arithmetic operation overflowed",
                    ));
                }
                Ok(kind_a.int_result(&other, a / b))
            }
            NumPair::Floats(a, b) => Ok(kind_a.float_result(&other, a / b)),
        }
    }
    pub fn div_un(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.int_pair(&other) {
            Some((a, b)) => {
                if b == 0 {
                    return Err(Error::managed(
                        "System.DivideByZeroException",
                        "attempted to divide by zero",
                    ));
                }
                Ok(kind_a.int_result(&other, ((a as u64) / (b as u64)) as i64))
            }
            None => Err(Error::runtime("div.un on floats")),
        }
    }
    #[allow(clippy::should_implement_trait)]
    pub fn rem(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.numeric_pair(&other)? {
            NumPair::Ints(a, b) => {
                if b == 0 {
                    return Err(Error::managed(
                        "System.DivideByZeroException",
                        "attempted to divide by zero",
                    ));
                }
                Ok(kind_a.int_result(&other, a.wrapping_rem(b)))
            }
            NumPair::Floats(a, b) => Ok(kind_a.float_result(&other, a % b)),
        }
    }
    pub fn rem_un(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        match self.int_pair(&other) {
            Some((a, b)) => {
                if b == 0 {
                    return Err(Error::managed(
                        "System.DivideByZeroException",
                        "attempted to divide by zero",
                    ));
                }
                Ok(kind_a.int_result(&other, ((a as u64) % (b as u64)) as i64))
            }
            None => Err(Error::runtime("rem.un on floats")),
        }
    }
    pub fn and(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        let (a, b) = self
            .int_pair(&other)
            .ok_or_else(|| Error::runtime("and on non-integers"))?;
        Ok(kind_a.int_result(&other, a & b))
    }
    pub fn or(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        let (a, b) = self
            .int_pair(&other)
            .ok_or_else(|| Error::runtime("or on non-integers"))?;
        Ok(kind_a.int_result(&other, a | b))
    }
    pub fn xor(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        let (a, b) = self
            .int_pair(&other)
            .ok_or_else(|| Error::runtime("xor on non-integers"))?;
        Ok(kind_a.int_result(&other, a ^ b))
    }
    #[allow(clippy::should_implement_trait)]
    pub fn shl(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        let (a, b) = self
            .int_pair(&other)
            .ok_or_else(|| Error::runtime("shl on non-integers"))?;
        let bits: u32 = if matches!(kind_a, Value::I8(_)) {
            63
        } else {
            31
        };
        Ok(kind_a.int_result(&other, a.wrapping_shl((b as u32) & bits)))
    }
    #[allow(clippy::should_implement_trait)]
    pub fn shr(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        let (a, b) = self
            .int_pair(&other)
            .ok_or_else(|| Error::runtime("shr on non-integers"))?;
        let bits: u32 = if matches!(kind_a, Value::I8(_)) {
            63
        } else {
            31
        };
        Ok(kind_a.int_result(&other, a.wrapping_shr((b as u32) & bits)))
    }
    pub fn shr_un(self, other: Value) -> Result<Value> {
        let kind_a = self.clone();
        let (a, b) = self
            .int_pair(&other)
            .ok_or_else(|| Error::runtime("shr.un on non-integers"))?;
        let wide = matches!(kind_a, Value::I8(_));
        let bits: u32 = if wide { 63 } else { 31 };
        let v = if wide {
            ((a as u64).wrapping_shr((b as u32) & bits)) as i64
        } else {
            (((a as u32).wrapping_shr((b as u32) & bits)) as i32) as i64
        };
        Ok(kind_a.int_result(&other, v))
    }
}

enum NumPair {
    Ints(i64, i64),
    Floats(f64, f64),
}
