//! CIL instruction set (ECMA-335 Partition III), opcode table and method body
//! decoding (tiny + fat headers, section/EH blocks).

use crate::b_cursor::Cursor;
use crate::error::{Error, Result};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Op {
    Nop = 0x0000,
    Break = 0x0001,
    Ldarg0 = 0x0002,
    Ldarg1 = 0x0003,
    Ldarg2 = 0x0004,
    Ldarg3 = 0x0005,
    Ldloc0 = 0x0006,
    Ldloc1 = 0x0007,
    Ldloc2 = 0x0008,
    Ldloc3 = 0x0009,
    Stloc0 = 0x000A,
    Stloc1 = 0x000B,
    Stloc2 = 0x000C,
    Stloc3 = 0x000D,
    LdargS = 0x000E,
    LdargaS = 0x000F,
    StargS = 0x0010,
    LdlocS = 0x0011,
    LdlocaS = 0x0012,
    StlocS = 0x0013,
    Ldnull = 0x0014,
    LdcI4M1 = 0x0015,
    LdcI4_0 = 0x0016,
    LdcI4_1 = 0x0017,
    LdcI4_2 = 0x0018,
    LdcI4_3 = 0x0019,
    LdcI4_4 = 0x001A,
    LdcI4_5 = 0x001B,
    LdcI4_6 = 0x001C,
    LdcI4_7 = 0x001D,
    LdcI4_8 = 0x001E,
    LdcI4S = 0x001F,
    LdcI4 = 0x0020,
    LdcI8 = 0x0021,
    LdcR4 = 0x0022,
    LdcR8 = 0x0023,
    Dup = 0x0025,
    Pop = 0x0026,
    Jmp = 0x0027,
    Call = 0x0028,
    Calli = 0x0029,
    Ret = 0x002A,
    BrS = 0x002B,
    BrfalseS = 0x002C,
    BrtrueS = 0x002D,
    BeqS = 0x002E,
    BgeS = 0x002F,
    BgtS = 0x0030,
    BleS = 0x0031,
    BltS = 0x0032,
    BneUnS = 0x0033,
    BgeUnS = 0x0034,
    BgtUnS = 0x0035,
    BleUnS = 0x0036,
    BltUnS = 0x0037,
    Br = 0x0038,
    Brfalse = 0x0039,
    Brtrue = 0x003A,
    Beq = 0x003B,
    Bge = 0x003C,
    Bgt = 0x003D,
    Ble = 0x003E,
    Blt = 0x003F,
    BneUn = 0x0040,
    BgeUn = 0x0041,
    BgtUn = 0x0042,
    BleUn = 0x0043,
    BltUn = 0x0044,
    Switch = 0x0045,
    LdindI1 = 0x0046,
    LdindU1 = 0x0047,
    LdindI2 = 0x0048,
    LdindU2 = 0x0049,
    LdindI4 = 0x004A,
    LdindU4 = 0x004B,
    LdindI8 = 0x004C,
    LdindI = 0x004D,
    LdindR4 = 0x004E,
    LdindR8 = 0x004F,
    LdindRef = 0x0050,
    StindRef = 0x0051,
    StindI1 = 0x0052,
    StindI2 = 0x0053,
    StindI4 = 0x0054,
    StindI8 = 0x0055,
    StindR4 = 0x0056,
    StindR8 = 0x0057,
    Add = 0x0058,
    Sub = 0x0059,
    Mul = 0x005A,
    Div = 0x005B,
    DivUn = 0x005C,
    Rem = 0x005D,
    RemUn = 0x005E,
    And = 0x005F,
    Or = 0x0060,
    Xor = 0x0061,
    Shl = 0x0062,
    Shr = 0x0063,
    ShrUn = 0x0064,
    Neg = 0x0065,
    Not = 0x0066,
    ConvI1 = 0x0067,
    ConvI2 = 0x0068,
    ConvI4 = 0x0069,
    ConvI8 = 0x006A,
    ConvR4 = 0x006B,
    ConvR8 = 0x006C,
    ConvU4 = 0x006D,
    ConvU8 = 0x006E,
    Callvirt = 0x006F,
    Cpobj = 0x0070,
    Ldobj = 0x0071,
    Ldstr = 0x0072,
    Newobj = 0x0073,
    Castclass = 0x0074,
    Isinst = 0x0075,
    ConvRUn = 0x0076,
    Unbox = 0x0079,
    Throw = 0x007A,
    Ldfld = 0x007B,
    Ldflda = 0x007C,
    Stfld = 0x007D,
    Ldsfld = 0x007E,
    Ldsflda = 0x007F,
    Stsfld = 0x0080,
    Stobj = 0x0081,
    ConvOvfI1Un = 0x0082,
    ConvOvfI2Un = 0x0083,
    ConvOvfI4Un = 0x0084,
    ConvOvfI8Un = 0x0085,
    ConvOvfU1Un = 0x0086,
    ConvOvfU2Un = 0x0087,
    ConvOvfU4Un = 0x0088,
    ConvOvfU8Un = 0x0089,
    ConvOvfIUn = 0x008A,
    ConvOvfUUn = 0x008B,
    Box = 0x008C,
    Newarr = 0x008D,
    Ldlen = 0x008E,
    Ldelema = 0x008F,
    LdelemI1 = 0x0090,
    LdelemU1 = 0x0091,
    LdelemI2 = 0x0092,
    LdelemU2 = 0x0093,
    LdelemI4 = 0x0094,
    LdelemU4 = 0x0095,
    LdelemI8 = 0x0096,
    LdelemI = 0x0097,
    LdelemR4 = 0x0098,
    LdelemR8 = 0x0099,
    LdelemRef = 0x009A,
    StelemI = 0x009B,
    StelemI1 = 0x009C,
    StelemI2 = 0x009D,
    StelemI4 = 0x009E,
    StelemI8 = 0x009F,
    StelemR4 = 0x00A0,
    StelemR8 = 0x00A1,
    StelemRef = 0x00A2,
    Ldelem = 0x00A3,
    Stelem = 0x00A4,
    UnboxAny = 0x00A5,
    ConvOvfI1 = 0x00B3,
    ConvOvfU1 = 0x00B4,
    ConvOvfI2 = 0x00B5,
    ConvOvfU2 = 0x00B6,
    ConvOvfI4 = 0x00B7,
    ConvOvfU4 = 0x00B8,
    ConvOvfI8 = 0x00B9,
    ConvOvfU8 = 0x00BA,
    Refanyval = 0x00C2,
    Ckfinite = 0x00C3,
    Mkrefany = 0x00C6,
    Ldtoken = 0x00D0,
    ConvU2 = 0x00D1,
    ConvU1 = 0x00D2,
    ConvI = 0x00D3,
    ConvOvfI = 0x00D4,
    ConvOvfU = 0x00D5,
    AddOvf = 0x00D6,
    AddOvfUn = 0x00D7,
    MulOvf = 0x00D8,
    MulOvfUn = 0x00D9,
    SubOvf = 0x00DA,
    SubOvfUn = 0x00DB,
    Endfinally = 0x00DC,
    Leave = 0x00DD,
    LeaveS = 0x00DE,
    StindI = 0x00DF,
    ConvU = 0x00E0,
    // 0xFE prefixed
    Arglist = 0xFE00,
    Ceq = 0xFE01,
    Cgt = 0xFE02,
    CgtUn = 0xFE03,
    Clt = 0xFE04,
    CltUn = 0xFE05,
    Ldftn = 0xFE06,
    Ldvirtftn = 0xFE07,
    Ldarg = 0xFE09,
    Ldarga = 0xFE0A,
    Starg = 0xFE0B,
    Ldloc = 0xFE0C,
    Ldloca = 0xFE0D,
    Stloc = 0xFE0E,
    Localloc = 0xFE0F,
    Endfilter = 0xFE11,
    Unaligned = 0xFE12,
    Volatile = 0xFE13,
    Tailcall = 0xFE14,
    Initobj = 0xFE15,
    Constrained = 0xFE16,
    Cpblk = 0xFE17,
    Initblk = 0xFE18,
    Rethrow = 0xFE1A,
    Sizeof = 0xFE1C,
    Refanytype = 0xFE1D,
    Readonly = 0xFE1E,
}

impl Op {
    pub fn from_opcode(byte0: u8, byte1: Option<u8>) -> Option<Op> {
        let code: u16 = match byte1 {
            Some(b1) => 0xFE00 | b1 as u16,
            None => byte0 as u16,
        };
        Some(match code {
            0x0000 => Op::Nop,
            0x0001 => Op::Break,
            0x0002 => Op::Ldarg0,
            0x0003 => Op::Ldarg1,
            0x0004 => Op::Ldarg2,
            0x0005 => Op::Ldarg3,
            0x0006 => Op::Ldloc0,
            0x0007 => Op::Ldloc1,
            0x0008 => Op::Ldloc2,
            0x0009 => Op::Ldloc3,
            0x000A => Op::Stloc0,
            0x000B => Op::Stloc1,
            0x000C => Op::Stloc2,
            0x000D => Op::Stloc3,
            0x000E => Op::LdargS,
            0x000F => Op::LdargaS,
            0x0010 => Op::StargS,
            0x0011 => Op::LdlocS,
            0x0012 => Op::LdlocaS,
            0x0013 => Op::StlocS,
            0x0014 => Op::Ldnull,
            0x0015 => Op::LdcI4M1,
            0x0016 => Op::LdcI4_0,
            0x0017 => Op::LdcI4_1,
            0x0018 => Op::LdcI4_2,
            0x0019 => Op::LdcI4_3,
            0x001A => Op::LdcI4_4,
            0x001B => Op::LdcI4_5,
            0x001C => Op::LdcI4_6,
            0x001D => Op::LdcI4_7,
            0x001E => Op::LdcI4_8,
            0x001F => Op::LdcI4S,
            0x0020 => Op::LdcI4,
            0x0021 => Op::LdcI8,
            0x0022 => Op::LdcR4,
            0x0023 => Op::LdcR8,
            0x0025 => Op::Dup,
            0x0026 => Op::Pop,
            0x0027 => Op::Jmp,
            0x0028 => Op::Call,
            0x0029 => Op::Calli,
            0x002A => Op::Ret,
            0x002B => Op::BrS,
            0x002C => Op::BrfalseS,
            0x002D => Op::BrtrueS,
            0x002E => Op::BeqS,
            0x002F => Op::BgeS,
            0x0030 => Op::BgtS,
            0x0031 => Op::BleS,
            0x0032 => Op::BltS,
            0x0033 => Op::BneUnS,
            0x0034 => Op::BgeUnS,
            0x0035 => Op::BgtUnS,
            0x0036 => Op::BleUnS,
            0x0037 => Op::BltUnS,
            0x0038 => Op::Br,
            0x0039 => Op::Brfalse,
            0x003A => Op::Brtrue,
            0x003B => Op::Beq,
            0x003C => Op::Bge,
            0x003D => Op::Bgt,
            0x003E => Op::Ble,
            0x003F => Op::Blt,
            0x0040 => Op::BneUn,
            0x0041 => Op::BgeUn,
            0x0042 => Op::BgtUn,
            0x0043 => Op::BleUn,
            0x0044 => Op::BltUn,
            0x0045 => Op::Switch,
            0x0046 => Op::LdindI1,
            0x0047 => Op::LdindU1,
            0x0048 => Op::LdindI2,
            0x0049 => Op::LdindU2,
            0x004A => Op::LdindI4,
            0x004B => Op::LdindU4,
            0x004C => Op::LdindI8,
            0x004D => Op::LdindI,
            0x004E => Op::LdindR4,
            0x004F => Op::LdindR8,
            0x0050 => Op::LdindRef,
            0x0051 => Op::StindRef,
            0x0052 => Op::StindI1,
            0x0053 => Op::StindI2,
            0x0054 => Op::StindI4,
            0x0055 => Op::StindI8,
            0x0056 => Op::StindR4,
            0x0057 => Op::StindR8,
            0x0058 => Op::Add,
            0x0059 => Op::Sub,
            0x005A => Op::Mul,
            0x005B => Op::Div,
            0x005C => Op::DivUn,
            0x005D => Op::Rem,
            0x005E => Op::RemUn,
            0x005F => Op::And,
            0x0060 => Op::Or,
            0x0061 => Op::Xor,
            0x0062 => Op::Shl,
            0x0063 => Op::Shr,
            0x0064 => Op::ShrUn,
            0x0065 => Op::Neg,
            0x0066 => Op::Not,
            0x0067 => Op::ConvI1,
            0x0068 => Op::ConvI2,
            0x0069 => Op::ConvI4,
            0x006A => Op::ConvI8,
            0x006B => Op::ConvR4,
            0x006C => Op::ConvR8,
            0x006D => Op::ConvU4,
            0x006E => Op::ConvU8,
            0x006F => Op::Callvirt,
            0x0070 => Op::Cpobj,
            0x0071 => Op::Ldobj,
            0x0072 => Op::Ldstr,
            0x0073 => Op::Newobj,
            0x0074 => Op::Castclass,
            0x0075 => Op::Isinst,
            0x0076 => Op::ConvRUn,
            0x0079 => Op::Unbox,
            0x007A => Op::Throw,
            0x007B => Op::Ldfld,
            0x007C => Op::Ldflda,
            0x007D => Op::Stfld,
            0x007E => Op::Ldsfld,
            0x007F => Op::Ldsflda,
            0x0080 => Op::Stsfld,
            0x0081 => Op::Stobj,
            0x0082 => Op::ConvOvfI1Un,
            0x0083 => Op::ConvOvfI2Un,
            0x0084 => Op::ConvOvfI4Un,
            0x0085 => Op::ConvOvfI8Un,
            0x0086 => Op::ConvOvfU1Un,
            0x0087 => Op::ConvOvfU2Un,
            0x0088 => Op::ConvOvfU4Un,
            0x0089 => Op::ConvOvfU8Un,
            0x008A => Op::ConvOvfIUn,
            0x008B => Op::ConvOvfUUn,
            0x008C => Op::Box,
            0x008D => Op::Newarr,
            0x008E => Op::Ldlen,
            0x008F => Op::Ldelema,
            0x0090 => Op::LdelemI1,
            0x0091 => Op::LdelemU1,
            0x0092 => Op::LdelemI2,
            0x0093 => Op::LdelemU2,
            0x0094 => Op::LdelemI4,
            0x0095 => Op::LdelemU4,
            0x0096 => Op::LdelemI8,
            0x0097 => Op::LdelemI,
            0x0098 => Op::LdelemR4,
            0x0099 => Op::LdelemR8,
            0x009A => Op::LdelemRef,
            0x009B => Op::StelemI,
            0x009C => Op::StelemI1,
            0x009D => Op::StelemI2,
            0x009E => Op::StelemI4,
            0x009F => Op::StelemI8,
            0x00A0 => Op::StelemR4,
            0x00A1 => Op::StelemR8,
            0x00A2 => Op::StelemRef,
            0x00A3 => Op::Ldelem,
            0x00A4 => Op::Stelem,
            0x00A5 => Op::UnboxAny,
            0x00B3 => Op::ConvOvfI1,
            0x00B4 => Op::ConvOvfU1,
            0x00B5 => Op::ConvOvfI2,
            0x00B6 => Op::ConvOvfU2,
            0x00B7 => Op::ConvOvfI4,
            0x00B8 => Op::ConvOvfU4,
            0x00B9 => Op::ConvOvfI8,
            0x00BA => Op::ConvOvfU8,
            0x00C2 => Op::Refanyval,
            0x00C3 => Op::Ckfinite,
            0x00C6 => Op::Mkrefany,
            0x00D0 => Op::Ldtoken,
            0x00D1 => Op::ConvU2,
            0x00D2 => Op::ConvU1,
            0x00D3 => Op::ConvI,
            0x00D4 => Op::ConvOvfI,
            0x00D5 => Op::ConvOvfU,
            0x00D6 => Op::AddOvf,
            0x00D7 => Op::AddOvfUn,
            0x00D8 => Op::MulOvf,
            0x00D9 => Op::MulOvfUn,
            0x00DA => Op::SubOvf,
            0x00DB => Op::SubOvfUn,
            0x00DC => Op::Endfinally,
            0x00DD => Op::Leave,
            0x00DE => Op::LeaveS,
            0x00DF => Op::StindI,
            0x00E0 => Op::ConvU,
            0xFE00 => Op::Arglist,
            0xFE01 => Op::Ceq,
            0xFE02 => Op::Cgt,
            0xFE03 => Op::CgtUn,
            0xFE04 => Op::Clt,
            0xFE05 => Op::CltUn,
            0xFE06 => Op::Ldftn,
            0xFE07 => Op::Ldvirtftn,
            0xFE09 => Op::Ldarg,
            0xFE0A => Op::Ldarga,
            0xFE0B => Op::Starg,
            0xFE0C => Op::Ldloc,
            0xFE0D => Op::Ldloca,
            0xFE0E => Op::Stloc,
            0xFE0F => Op::Localloc,
            0xFE11 => Op::Endfilter,
            0xFE12 => Op::Unaligned,
            0xFE13 => Op::Volatile,
            0xFE14 => Op::Tailcall,
            0xFE15 => Op::Initobj,
            0xFE16 => Op::Constrained,
            0xFE17 => Op::Cpblk,
            0xFE18 => Op::Initblk,
            0xFE1A => Op::Rethrow,
            0xFE1C => Op::Sizeof,
            0xFE1D => Op::Refanytype,
            0xFE1E => Op::Readonly,
            _ => return None,
        })
    }
}

/// Inline operand kinds. Values are raw; interpretation is up to the runtime.
#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    None,
    I8(i8),
    I32(i32),
    I64(i64),
    R4(f32),
    R8(f64),
    U8(u8),
    U16(u16),
    /// Metadata token (TypeDef/Ref/Spec, MethodDef/Ref/Spec, Field, MemberRef, String…).
    Token(u32),
    /// Branch target, absolute IL offset.
    BranchTarget(u32),
    /// Switch targets, absolute IL offsets.
    SwitchTargets(Vec<u32>),
}

#[derive(Debug, Clone)]
pub struct Instr {
    pub offset: u32,
    pub op: Op,
    pub operand: Operand,
    /// total size in bytes
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    Fat,
    Tiny,
}

#[derive(Debug, Clone)]
pub struct ExceptionClause {
    pub kind: u32, // 0=exception, 1=filter, 2=finally, 4=fault
    pub try_offset: u32,
    pub try_length: u32,
    pub handler_offset: u32,
    pub handler_length: u32,
    pub class_token_or_filter_offset: u32,
}

#[derive(Debug)]
pub struct MethodBody {
    pub max_stack: u32,
    pub code: Vec<u8>,
    pub local_sig_token: u32, // token into StandAloneSig or 0
    pub init_locals: bool,
    pub instrs: Vec<Instr>,
    pub eh: Vec<ExceptionClause>,
    /// IL offset -> index in `instrs`. Precomputed at decode time; every
    /// branch target is guaranteed to be a key here (validated in `decode`).
    pub il_index: HashMap<u32, usize>,
}

impl MethodBody {
    /// Index in `instrs` of the instruction at IL offset `il`. Validated at
    /// decode time for branch targets; a miss means malformed IL.
    pub fn il_to_index(&self, il: u32) -> Result<usize> {
        self.il_index.get(&il).copied().ok_or_else(|| {
            Error::fmt_err(format!(
                "branch target 0x{il:X} not an instruction boundary"
            ))
        })
    }
}

pub const FAT_HEADER: u8 = 0x3;
pub const TINY_HEADER: u8 = 0x2;
pub const MORE_SECTS: u8 = 0x8;
pub const EH_TABLE: u8 = 0x1;

impl MethodBody {
    /// Parse a method body from the image at the given RVA.
    pub fn decode(pe: &crate::pe::PeImage, rva: u32) -> Result<MethodBody> {
        let off = pe
            .rva_to_offset(rva)
            .ok_or_else(|| Error::fmt_err(format!("method body RVA 0x{rva:X} not mapped")))?;
        let data = &pe.data[off..];

        if data.is_empty() {
            return Err(Error::fmt_err("empty method body"));
        }

        let first = data[0];
        let kind = first & 0x3;

        let (max_stack, code_size, local_sig_token, init_locals, more_sects, header_size) =
            if kind == TINY_HEADER {
                let code_size = (first >> 2) as usize;
                (8u32, code_size, 0u32, false, false, 1usize)
            } else if kind == FAT_HEADER {
                let mut c = Cursor::new(data, 0);
                let flags_and_size = c.read_u16()?;
                let flags = (flags_and_size & 0xFFF) as u8;
                let header_words = (flags_and_size >> 12) as usize;
                let header_size = header_words * 4;
                if header_words < 3 {
                    return Err(Error::fmt_err(format!(
                        "fat method header is too small ({header_words} words)"
                    )));
                }
                let max_stack = c.read_u16()? as u32;
                let code_size = c.read_u32()? as usize;
                let local_sig = c.read_u32()?;
                let more_sects = flags & MORE_SECTS != 0;
                let init_locals = flags & 0x10 != 0;
                (
                    max_stack,
                    code_size,
                    local_sig,
                    init_locals,
                    more_sects,
                    header_size,
                )
            } else {
                return Err(Error::fmt_err(format!(
                    "bad method body header byte 0x{first:02X}"
                )));
            };

        let code_start = header_size;
        let code_end = code_start
            .checked_add(code_size)
            .ok_or_else(|| Error::fmt_err("method code size overflows address space"))?;
        if code_end > data.len() {
            return Err(Error::fmt_err("method code out of range"));
        }
        let code = data[code_start..code_end].to_vec();

        let mut eh = Vec::new();
        if more_sects {
            let sect_start = code_end
                .checked_add(3)
                .map(|v| v & !3)
                .ok_or_else(|| Error::fmt_err("EH section offset overflows"))?;
            if sect_start >= data.len() {
                return Err(Error::fmt_err("EH section outside method body"));
            }
            let mut c = Cursor::new(data, sect_start);
            let kind_byte = c.read_u8()?;
            let fat = kind_byte & 0x40 != 0;
            let eh_table = kind_byte & EH_TABLE != 0;
            let data_size: u32 = if fat {
                let lo = c.read_u8()? as u32;
                let hi = c.read_u8()? as u32;
                let top = c.read_u8()? as u32;
                lo | (hi << 8) | (top << 16)
            } else {
                let size = c.read_u8()? as u32;
                let _reserved = c.read_u16()?;
                size
            };

            let clause_size: usize = if fat { 24 } else { 12 };
            let data_size = data_size as usize;
            let (section_size, clause_count) = if eh_table {
                // ECMA-335 II.25.4.5 counts the 4-byte header in DataSize.
                // KSP's original Mono assembly stores only the clause payload.
                let payload_size = if data_size >= 4 && (data_size - 4).is_multiple_of(clause_size)
                {
                    data_size - 4
                } else if data_size > 0 && data_size.is_multiple_of(clause_size) {
                    data_size
                } else {
                    return Err(Error::fmt_err(format!(
                        "malformed EH section data size {data_size} (fat={fat})"
                    )));
                };
                let section_size = if payload_size == data_size {
                    4usize
                        .checked_add(data_size)
                        .ok_or_else(|| Error::fmt_err("EH section size overflows"))?
                } else {
                    data_size
                };
                (section_size, payload_size / clause_size)
            } else {
                (data_size, 0)
            };
            if section_size < 4 {
                return Err(Error::fmt_err(format!(
                    "malformed method section data size {data_size}"
                )));
            }
            let section_end = sect_start
                .checked_add(section_size)
                .ok_or_else(|| Error::fmt_err("method section size overflows"))?;
            if section_end > data.len() {
                return Err(Error::fmt_err("method section out of range"));
            }

            if eh_table {
                for _ in 0..clause_count {
                    if fat {
                        let kind = c.read_u32()?;
                        let try_offset = c.read_u32()?;
                        let try_length = c.read_u32()?;
                        let handler_offset = c.read_u32()?;
                        let handler_length = c.read_u32()?;
                        let token = c.read_u32()?;
                        eh.push(ExceptionClause {
                            kind,
                            try_offset,
                            try_length,
                            handler_offset,
                            handler_length,
                            class_token_or_filter_offset: token,
                        });
                    } else {
                        let kind = c.read_u16()? as u32;
                        let try_offset = c.read_u16()? as u32;
                        let try_length = c.read_u8()? as u32;
                        let handler_offset = c.read_u16()? as u32;
                        let handler_length = c.read_u8()? as u32;
                        let token = c.read_u32()?;
                        eh.push(ExceptionClause {
                            kind,
                            try_offset,
                            try_length,
                            handler_offset,
                            handler_length,
                            class_token_or_filter_offset: token,
                        });
                    }
                }
            }
        }

        let instrs = decode_all(&code)?;
        let il_index = build_il_index(&instrs);
        validate_branch_targets(&instrs, &il_index, code.len())?;

        Ok(MethodBody {
            max_stack,
            code,
            local_sig_token,
            init_locals,
            instrs,
            eh,
            il_index,
        })
    }
}

/// Map every instruction's IL offset to its index in the decoded list.
fn build_il_index(instrs: &[Instr]) -> HashMap<u32, usize> {
    instrs
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.offset, i))
        .collect()
}

/// Every branch/switch/leave target must land on an instruction boundary
/// inside the method. Otherwise the executor would later jump into the middle
/// of an instruction or off the end with a confusing failure (or none).
fn validate_branch_targets(
    instrs: &[Instr],
    il_index: &HashMap<u32, usize>,
    code_len: usize,
) -> Result<()> {
    let check = |from: &Instr, target: u32| -> Result<()> {
        if target as usize >= code_len {
            return Err(Error::fmt_err(format!(
                "branch from 0x{:X} targets 0x{target:X} outside code (0x{code_len:X} bytes)",
                from.offset
            )));
        }
        if !il_index.contains_key(&target) {
            return Err(Error::fmt_err(format!(
                "branch from 0x{:X} targets 0x{target:X} which is not an instruction boundary",
                from.offset
            )));
        }
        Ok(())
    };
    for ins in instrs {
        match &ins.operand {
            Operand::BranchTarget(t) => check(ins, *t)?,
            Operand::SwitchTargets(ts) => {
                for t in ts {
                    check(ins, *t)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Decode the whole IL stream into instructions.
pub fn decode_all(code: &[u8]) -> Result<Vec<Instr>> {
    let mut c = Cursor::from_slice(code);
    let mut out = Vec::new();
    while c.pos() < code.len() {
        let offset = c.pos() as u32;
        let b0 = c.read_u8()?;
        let (op, consumed2) = if b0 == 0xFE {
            let b1 = c.read_u8()?;
            (Op::from_opcode(0xFE, Some(b1)), true)
        } else {
            (Op::from_opcode(b0, None), false)
        };
        let op =
            op.ok_or_else(|| Error::unsupported(format!("unknown opcode at IL 0x{offset:X}")))?;
        let operand = read_operand(op, &mut c, offset, consumed2)?;
        let size = c.pos() as u32 - offset;
        out.push(Instr {
            offset,
            op,
            operand,
            size,
        });
    }
    Ok(out)
}

fn read_operand(op: Op, c: &mut Cursor, instr_offset: u32, two_byte: bool) -> Result<Operand> {
    let _ = two_byte;
    use Op::*;
    Ok(match op {
        // no operand
        Nop | Break | Ldarg0 | Ldarg1 | Ldarg2 | Ldarg3 | Ldloc0 | Ldloc1 | Ldloc2 | Ldloc3
        | Stloc0 | Stloc1 | Stloc2 | Stloc3 | Ldnull | LdcI4M1 | LdcI4_0 | LdcI4_1 | LdcI4_2
        | LdcI4_3 | LdcI4_4 | LdcI4_5 | LdcI4_6 | LdcI4_7 | LdcI4_8 | Dup | Pop | Ret | Add
        | Sub | Mul | Div | DivUn | Rem | RemUn | And | Or | Xor | Shl | Shr | ShrUn | Neg
        | Not | ConvI1 | ConvI2 | ConvI4 | ConvI8 | ConvR4 | ConvR8 | ConvU4 | ConvU8 | ConvRUn
        | Throw | Endfinally | Ceq | Cgt | CgtUn | Clt | CltUn | ConvU2 | ConvU1 | ConvI
        | ConvU | ConvOvfI1 | ConvOvfU1 | ConvOvfI2 | ConvOvfU2 | ConvOvfI4 | ConvOvfU4
        | ConvOvfI8 | ConvOvfU8 | AddOvf | AddOvfUn | MulOvf | MulOvfUn | SubOvf | SubOvfUn
        | ConvOvfI | ConvOvfU | ConvOvfI1Un | ConvOvfI2Un | ConvOvfI4Un | ConvOvfI8Un
        | ConvOvfU1Un | ConvOvfU2Un | ConvOvfU4Un | ConvOvfU8Un | ConvOvfIUn | ConvOvfUUn
        | Ckfinite | Refanytype | Arglist | Endfilter | Volatile | Tailcall | Readonly
        | Rethrow | Unaligned | Localloc | Cpblk | Initblk | StindI | StindRef | StindI1
        | StindI2 | StindI4 | StindI8 | StindR4 | StindR8 | LdindI1 | LdindU1 | LdindI2
        | LdindU2 | LdindI4 | LdindU4 | LdindI8 | LdindI | LdindR4 | LdindR8 | LdindRef | Ldlen
        | StelemI | StelemI1 | StelemI2 | StelemI4 | StelemI8 | StelemR4 | StelemR8 | StelemRef
        | LdelemI1 | LdelemU1 | LdelemI2 | LdelemU2 | LdelemI4 | LdelemU4 | LdelemI8 | LdelemI
        | LdelemR4 | LdelemR8 | LdelemRef => Operand::None,

        // u8 (short variable)
        LdargS | LdargaS | StargS | LdlocS | LdlocaS | StlocS => {
            let v = c.read_u8()?;
            Operand::U8(v)
        }
        LdcI4S => {
            let v = c.read_u8()? as i8;
            Operand::I8(v)
        }
        // u16
        Ldarg | Ldarga | Starg | Ldloc | Ldloca | Stloc => {
            let v = c.read_u16()?;
            Operand::U16(v)
        }
        // i32
        LdcI4 => Operand::I32(c.read_i32()?),
        LdcI8 => {
            let v = c.read_u64()? as i64;
            Operand::I64(v)
        }
        LdcR4 => {
            let v = c.read_u32()?;
            Operand::R4(f32::from_bits(v))
        }
        LdcR8 => {
            let v = c.read_u64()?;
            Operand::R8(f64::from_bits(v))
        }
        // branch (short, 1-byte signed offset)
        BrS | BrfalseS | BrtrueS | BeqS | BgeS | BgtS | BleS | BltS | BneUnS | BgeUnS | BgtUnS
        | BleUnS | BltUnS | LeaveS => {
            let delta = c.read_u8()? as i8 as i32;
            let next = c.pos() as u32;
            let target = (next as i32 + delta) as u32;
            let _ = instr_offset;
            Operand::BranchTarget(target)
        }
        // branch (long, 4-byte signed offset)
        Br | Brfalse | Brtrue | Beq | Bge | Bgt | Ble | Blt | BneUn | BgeUn | BgtUn | BleUn
        | BltUn | Leave => {
            let delta = c.read_i32()?;
            let next = c.pos() as u32;
            let target = (next as i64 + delta as i64) as u32;
            Operand::BranchTarget(target)
        }
        Switch => {
            let n = c.read_u32()? as usize;
            // All deltas are relative to the end of the switch instruction.
            // Compute the base first with overflow checks; a hostile `n` would
            // otherwise wrap the target arithmetic (the final bounds check is
            // done by validate_branch_targets).
            let deltas_len = n
                .checked_mul(4)
                .ok_or_else(|| Error::fmt_err("switch target count overflows"))?;
            let base_pos = c
                .pos()
                .checked_add(deltas_len)
                .ok_or_else(|| Error::fmt_err("switch instruction overflows"))?;
            if base_pos > c.remaining() + c.pos() {
                return Err(Error::fmt_err("switch instruction truncated"));
            }
            let mut targets = Vec::with_capacity(n);
            for _ in 0..n {
                let delta = c.read_i32()?;
                targets.push((base_pos as i64 + delta as i64) as u32);
            }
            Operand::SwitchTargets(targets)
        }
        // inline token (method/field/type/string/sig)
        Call | Callvirt | Newobj | Jmp | Calli | Ldfld | Ldflda | Stfld | Ldsfld | Ldsflda
        | Stsfld | Ldobj | Stobj | Cpobj | Ldstr | Box | Newarr | Ldelema | Castclass | Isinst
        | Unbox | UnboxAny | Ldelem | Stelem | Sizeof | Ldtoken | Ldftn | Ldvirtftn
        | Constrained | Mkrefany | Refanyval | Initobj => {
            let t = c.read_u32()?;
            Operand::Token(t)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-assembled tiny body: header byte 0x1A = tiny, code size 6
    /// (0x1A >> 2). Code: ldc.i4.1; ldc.i4.2; add; ret (+2 pad bytes decoded
    /// as nop; nop... wait, keep exact: 6 bytes = 4 instrs).
    fn tiny_body(code: &[u8]) -> MethodBody {
        let mut data = vec![((code.len() as u8) << 2) | 0x2];
        data.extend_from_slice(code);
        let img = crate::pe::PeImage {
            data,
            sections: vec![crate::pe::Section {
                name: ".test".into(),
                virtual_size: 0x1000,
                virtual_address: 0,
                raw_size: 0x1000,
                raw_offset: 0,
            }],
            cli: crate::pe::CliHeader {
                metadata_rva: 0,
                metadata_size: 0,
                flags: 0,
                entry_point_token: 0,
            },
            is_pe32_plus: false,
            machine: crate::pe::MachineKind::X86,
            image_base: 0,
            size_of_headers: 0,
        };
        MethodBody::decode(&img, 0).unwrap()
    }

    #[test]
    fn decodes_tiny_body_and_builds_il_index() {
        // ldc.i4.1 (1B), ldc.i4.2 (1B), add (1B), ret (1B)
        let body = tiny_body(&[0x17, 0x18, 0x58, 0x2A]);
        assert_eq!(body.instrs.len(), 4);
        assert_eq!(body.max_stack, 8);
        assert_eq!(body.il_to_index(0).unwrap(), 0);
        assert_eq!(body.il_to_index(3).unwrap(), 3);
        assert!(body.il_to_index(4).is_err());
    }

    fn eh_body(fat_section: bool, data_size: u32, available_clause_bytes: usize) -> Vec<u8> {
        let mut data = vec![0x0B, 0x30, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0];
        data.push(0x2A); // ret
        data.resize(16, 0); // align section to four bytes
        let kind = if fat_section { 0x41 } else { 0x01 };
        data.push(kind);
        if fat_section {
            data.push(data_size as u8);
            data.push((data_size >> 8) as u8);
            data.push((data_size >> 16) as u8);
        } else {
            data.push(data_size as u8);
            data.extend_from_slice(&[0, 0]);
        }
        data.resize(data.len() + available_clause_bytes, 0);
        data
    }

    fn decode_body_bytes(data: Vec<u8>) -> Result<MethodBody> {
        let img = crate::pe::PeImage {
            data,
            sections: vec![crate::pe::Section {
                name: ".t".into(),
                virtual_size: 0x1000,
                virtual_address: 0,
                raw_size: 0x1000,
                raw_offset: 0,
            }],
            cli: crate::pe::CliHeader {
                metadata_rva: 0,
                metadata_size: 0,
                flags: 0,
                entry_point_token: 0,
            },
            is_pe32_plus: false,
            machine: crate::pe::MachineKind::X86,
            image_base: 0,
            size_of_headers: 0,
        };
        MethodBody::decode(&img, 0)
    }

    #[test]
    fn decodes_small_and_fat_eh_clauses_with_spec_and_ksp_sizes() {
        for (fat, data_size) in [(false, 16), (false, 12), (true, 28), (true, 24)] {
            let body =
                decode_body_bytes(eh_body(fat, data_size, if fat { 24 } else { 12 })).unwrap();
            assert_eq!(body.eh.len(), 1, "fat={fat}, DataSize={data_size}");
            assert_eq!(body.eh[0].kind, 0);
        }
    }

    #[test]
    fn rejects_truncated_and_malformed_eh_sections() {
        for (fat, data_size, available) in [
            (false, 16, 11), // spec size declares a full clause, bytes truncated
            (true, 28, 23),
            (false, 13, 13), // not an exact small-clause payload or total size
            (true, 25, 25),  // not an exact fat-clause payload or total size
            (false, 3, 3),   // smaller than the section header
        ] {
            let err = decode_body_bytes(eh_body(fat, data_size, available)).unwrap_err();
            assert!(
                matches!(err, Error::Format(_)),
                "fat={fat}, size={data_size}: {err:?}"
            );
        }
    }

    fn decode_err(code: &[u8]) -> Error {
        let mut data = vec![((code.len() as u8) << 2) | 0x2];
        data.extend_from_slice(code);
        let img = crate::pe::PeImage {
            data,
            sections: vec![crate::pe::Section {
                name: ".t".into(),
                virtual_size: 0x1000,
                virtual_address: 0,
                raw_size: 0x1000,
                raw_offset: 0,
            }],
            cli: crate::pe::CliHeader {
                metadata_rva: 0,
                metadata_size: 0,
                flags: 0,
                entry_point_token: 0,
            },
            is_pe32_plus: false,
            machine: crate::pe::MachineKind::X86,
            image_base: 0,
            size_of_headers: 0,
        };
        MethodBody::decode(&img, 0).unwrap_err()
    }

    #[test]
    fn rejects_branch_into_middle_of_instruction() {
        // ldc.i4 0x01020304 (5B at 0..5); br.s -3 -> target 2, mid-instruction
        let err = decode_err(&[0x20, 0x04, 0x03, 0x02, 0x01, 0x2B, 0xFB]);
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
    }

    #[test]
    fn rejects_branch_outside_code() {
        // br.s +100 at 0 -> target 102, code is 2 bytes
        let err = decode_err(&[0x2B, 0x64]);
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
    }

    #[test]
    fn rejects_switch_beyond_code() {
        // switch with n=1, target 0x0000FFFF (way past the 10-byte code)
        let code = [0x45, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x2A];
        let err = decode_err(&code);
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
    }

    #[test]
    fn accepts_valid_branch() {
        // ldc.i4.0 (@0, 1B); brfalse.s +1 (@1, next=4, target=5);
        // nop @4; ret @5.
        let code = [0x16, 0x2C, 0x01, 0x00, 0x2A];
        let body = tiny_body(&code);
        assert_eq!(body.instrs.len(), 4);
        match &body.instrs[1].operand {
            Operand::BranchTarget(t) => assert_eq!(*t, 4),
            other => panic!("expected branch, got {other:?}"),
        }
        assert_eq!(body.il_to_index(4).unwrap(), 3); // ret
    }
}
