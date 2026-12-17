//! CIL signature & type decoding (ECMA-335 II.23.2).
//!
//! Types are represented as a tree of `TypeSig`. Raw signatures come from the
//! `#Blob` heap as found in Field/MethodDef/MemberRef/TypeSpec rows.

use crate::b_cursor::Cursor;
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElementType {
    End = 0x00,
    Void = 0x01,
    Boolean = 0x02,
    Char = 0x03,
    I1 = 0x04,
    U1 = 0x05,
    I2 = 0x06,
    U2 = 0x07,
    I4 = 0x08,
    U4 = 0x09,
    I8 = 0x0A,
    U8 = 0x0B,
    R4 = 0x0C,
    R8 = 0x0D,
    String = 0x0E,
    Ptr = 0x0F,
    ByRef = 0x10,
    ValueType = 0x11,
    Class = 0x12,
    Var = 0x13,
    Array = 0x14,
    GenericInst = 0x15,
    TypedByRef = 0x16,
    I = 0x18,
    U = 0x19,
    FnPtr = 0x1B,
    Object = 0x1C,
    SzArray = 0x1D,
    MVar = 0x1E,
    CModReqOpt = 0x1F,
    CModOpt = 0x20,
    Internal = 0x21,
    Modifier = 0x22,
    Sentinel = 0x41,
    Pinned = 0x45,
}

impl ElementType {
    pub fn from_u8(v: u8) -> Option<ElementType> {
        use ElementType::*;
        Some(match v {
            0x00 => End,
            0x01 => Void,
            0x02 => Boolean,
            0x03 => Char,
            0x04 => I1,
            0x05 => U1,
            0x06 => I2,
            0x07 => U2,
            0x08 => I4,
            0x09 => U4,
            0x0A => I8,
            0x0B => U8,
            0x0C => R4,
            0x0D => R8,
            0x0E => String,
            0x0F => Ptr,
            0x10 => ByRef,
            0x11 => ValueType,
            0x12 => Class,
            0x13 => Var,
            0x14 => Array,
            0x15 => GenericInst,
            0x16 => TypedByRef,
            0x18 => I,
            0x19 => U,
            0x1B => FnPtr,
            0x1C => Object,
            0x1D => SzArray,
            0x1E => MVar,
            0x1F => CModReqOpt,
            0x20 => CModOpt,
            0x21 => Internal,
            0x22 => Modifier,
            0x41 => Sentinel,
            0x45 => Pinned,
            _ => return None,
        })
    }
}

/// A resolved reference to a type. We don't load referenced assemblies yet;
/// instead we keep the token that identifies it within *this* file plus the
/// display name for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeRef {
    /// token of TypeDef/TypeRef/TypeSpec row (0x02..., 0x01..., 0x1B...)
    Token(u32),
    /// Built-in primitive (System.Int32 etc.)
    Primitive(ElementType),
    /// The C# `object` / `string` / `void`.
    Void,
    Object,
    String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeSig {
    Void,
    Boolean,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    I,
    U,
    Object,
    String,
    /// VALUE or CLASS token reference
    Class(u32),
    ValueType(u32),
    Ptr(Box<TypeSig>),
    ByRef(Box<TypeSig>),
    SzArray(Box<TypeSig>),
    Var(u32),
    MVar(u32),
    GenericInst(Box<TypeSig>, Vec<TypeSig>),
    /// ARRAY with rank info (we keep it simple: rank, sizes/lobounds ignored)
    MultiDimArray(Box<TypeSig>, u32),
    FnPtr,
    TypedByRef,
}

pub struct MethodSignature {
    pub calling_convention: u8,
    pub generic_param_count: u32,
    pub param_count: u32,
    pub return_type: TypeSig,
    pub param_types: Vec<TypeSig>,
    pub has_this: bool,
    pub explicit_this: bool,
}

pub fn parse_type_sig(c: &mut Cursor) -> Result<TypeSig> {
    let b = c.read_u8()?;
    let et = ElementType::from_u8(b).ok_or_else(|| {
        Error::fmt_err(format!("unknown element type 0x{b:02X}"))
    })?;
    Ok(match et {
        ElementType::Void => TypeSig::Void,
        ElementType::Boolean => TypeSig::Boolean,
        ElementType::Char => TypeSig::Char,
        ElementType::I1 => TypeSig::I1,
        ElementType::U1 => TypeSig::U1,
        ElementType::I2 => TypeSig::I2,
        ElementType::U2 => TypeSig::U2,
        ElementType::I4 => TypeSig::I4,
        ElementType::U4 => TypeSig::U4,
        ElementType::I8 => TypeSig::I8,
        ElementType::U8 => TypeSig::U8,
        ElementType::R4 => TypeSig::R4,
        ElementType::R8 => TypeSig::R8,
        ElementType::I => TypeSig::I,
        ElementType::U => TypeSig::U,
        ElementType::Object => TypeSig::Object,
        ElementType::String => TypeSig::String,
        ElementType::TypedByRef => TypeSig::TypedByRef,
        ElementType::FnPtr => {
            // skip method signature for now
            let _ = parse_method_sig(c)?;
            TypeSig::FnPtr
        }
        ElementType::Ptr => {
            let inner = parse_type_sig(c)?;
            TypeSig::Ptr(Box::new(inner))
        }
        ElementType::ByRef => {
            let inner = parse_type_sig(c)?;
            TypeSig::ByRef(Box::new(inner))
        }
        ElementType::SzArray => {
            let inner = parse_type_sig(c)?;
            TypeSig::SzArray(Box::new(inner))
        }
        ElementType::Array => {
            let inner = parse_type_sig(c)?;
            let rank = c.read_compressed_u32()?;
            let num_sizes = c.read_compressed_u32()?;
            for _ in 0..num_sizes {
                c.read_compressed_u32()?;
            }
            let num_lobounds = c.read_compressed_u32()?;
            for _ in 0..num_lobounds {
                c.read_compressed_u32()?;
            }
            TypeSig::MultiDimArray(Box::new(inner), rank)
        }
        ElementType::Class | ElementType::ValueType => {
            let raw = c.read_compressed_u32()?;
            let (table, rid) = crate::md_tables::CodedIndexKind::TypeDefOrRef
                .decode(raw)
                .ok_or_else(|| {
                    Error::fmt_err(format!("invalid TypeDefOrRef coded index 0x{raw:X}"))
                })?;
            let token = crate::md_tables::make_token(table, rid);
            if et == ElementType::Class {
                TypeSig::Class(token)
            } else {
                TypeSig::ValueType(token)
            }
        }
        ElementType::Var => {
            let num = c.read_compressed_u32()?;
            TypeSig::Var(num)
        }
        ElementType::MVar => {
            let num = c.read_compressed_u32()?;
            TypeSig::MVar(num)
        }
        ElementType::GenericInst => {
            // base type then count/args
            let base = parse_type_sig(c)?;
            let count = c.read_compressed_u32()?;
            let mut args = Vec::with_capacity(count as usize);
            for _ in 0..count {
                args.push(parse_type_sig(c)?);
            }
            TypeSig::GenericInst(Box::new(base), args)
        }
        ElementType::CModReqOpt | ElementType::CModOpt => {
            // modifier token then the type
            let _ = c.read_compressed_u32()?;
            parse_type_sig(c)?
        }
        ElementType::Pinned => {
            // PINNED is a prefix modifier on the following type.
            return parse_type_sig(c);
        }
        ElementType::Sentinel => {
            // SENTINEL marks the start of varargs extras; stop parsing here.
            TypeSig::TypedByRef
        }
        e => {
            return Err(Error::unsupported(format!(
                "element type {:?} not supported",
                e
            )))
        }
    })
}

pub fn parse_method_sig(c: &mut Cursor) -> Result<MethodSignature> {
    let cc = c.read_u8()?;
    let has_this = cc & 0x20 != 0;
    let explicit_this = cc & 0x40 != 0;
    let generic = cc & 0x10 != 0;
    let generic_param_count = if generic { c.read_compressed_u32()? } else { 0 };
    let param_count = c.read_compressed_u32()?;
    let return_type = parse_type_sig(c)?;
    let mut params = Vec::with_capacity(param_count as usize);
    for _ in 0..param_count {
        params.push(parse_type_sig(c)?);
    }
    Ok(MethodSignature {
        calling_convention: cc & 0x0F,
        generic_param_count,
        param_count,
        return_type,
        param_types: params,
        has_this,
        explicit_this,
    })
}

/// A field signature: `0x06 <type>`.
pub fn parse_field_sig(c: &mut Cursor) -> Result<TypeSig> {
    let cc = c.read_u8()?;
    if cc != 0x06 {
        return Err(Error::fmt_err(format!(
            "bad field signature prefix 0x{cc:02X}"
        )));
    }
    parse_type_sig(c)
}

/// Local-var signature: `0x07 <count> <types...>`.
pub fn parse_localvar_sig(bytes: &[u8]) -> Result<Vec<TypeSig>> {
    let mut c = Cursor::from_slice(bytes);
    let cc = c.read_u8()?;
    if cc != 0x07 {
        return Err(Error::fmt_err("bad localvar sig prefix"));
    }
    let count = c.read_compressed_u32()?;
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        out.push(parse_type_sig(&mut c)?);
    }
    Ok(out)
}
