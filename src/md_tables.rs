//! ECMA-335 metadata table constants, row layouts and record types.
//!
//! Rows are parsed into typed records on demand; sizes of each row depend on the
//! heap index widths and on which tables are present in `#~`.

// ---------------------------------------------------------------------------
// Table ids
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TableId {
    Module = 0x00,
    TypeRef = 0x01,
    TypeDef = 0x02,
    FieldPtr = 0x03,
    Field = 0x04,
    MethodPtr = 0x05,
    MethodDef = 0x06,
    ParamPtr = 0x07,
    Param = 0x08,
    InterfaceImpl = 0x09,
    MemberRef = 0x0A,
    Constant = 0x0B,
    CustomAttribute = 0x0C,
    FieldMarshal = 0x0D,
    DeclSecurity = 0x0E,
    ClassLayout = 0x0F,
    FieldLayout = 0x10,
    StandAloneSig = 0x11,
    EventMap = 0x12,
    EventPtr = 0x13,
    Event = 0x14,
    PropertyMap = 0x15,
    PropertyPtr = 0x16,
    Property = 0x17,
    MethodSemantics = 0x18,
    MethodImpl = 0x19,
    ModuleRef = 0x1A,
    TypeSpec = 0x1B,
    ImplMap = 0x1C,
    FieldRva = 0x1D,
    EncLog = 0x1E,
    EncMap = 0x1F,
    Assembly = 0x20,
    AssemblyProcessor = 0x21,
    AssemblyOS = 0x22,
    AssemblyRef = 0x23,
    AssemblyRefProcessor = 0x24,
    AssemblyRefOS = 0x25,
    File = 0x26,
    ExportedType = 0x27,
    ManifestResource = 0x28,
    NestedClass = 0x29,
    GenericParam = 0x2A,
    MethodSpec = 0x2B,
    GenericParamConstraint = 0x2C,
    Document = 0x30,
    MethodDebugInformation = 0x31,
    LocalScope = 0x32,
    LocalVariable = 0x33,
    LocalConstant = 0x34,
    ImportScope = 0x35,
    StateMachineMethod = 0x36,
    CustomDebugInformation = 0x37,
    /// Pseudo-table for user strings (tokens 0x70......); not a real `#~`
    /// table, present so `token_table`/`token_rid` handle `ldstr` operands.
    UserStrings = 0x70,
}

pub const TABLE_COUNT: usize = 0x38;

impl TableId {
    pub fn from_u8(v: u8) -> Option<TableId> {
        use TableId::*;
        Some(match v {
            0x00 => Module,
            0x01 => TypeRef,
            0x02 => TypeDef,
            0x03 => FieldPtr,
            0x04 => Field,
            0x05 => MethodPtr,
            0x06 => MethodDef,
            0x07 => ParamPtr,
            0x08 => Param,
            0x09 => InterfaceImpl,
            0x0A => MemberRef,
            0x0B => Constant,
            0x0C => CustomAttribute,
            0x0D => FieldMarshal,
            0x0E => DeclSecurity,
            0x0F => ClassLayout,
            0x10 => FieldLayout,
            0x11 => StandAloneSig,
            0x12 => EventMap,
            0x13 => EventPtr,
            0x14 => Event,
            0x15 => PropertyMap,
            0x16 => PropertyPtr,
            0x17 => Property,
            0x18 => MethodSemantics,
            0x19 => MethodImpl,
            0x1A => ModuleRef,
            0x1B => TypeSpec,
            0x1C => ImplMap,
            0x1D => FieldRva,
            0x1E => EncLog,
            0x1F => EncMap,
            0x20 => Assembly,
            0x21 => AssemblyProcessor,
            0x22 => AssemblyOS,
            0x23 => AssemblyRef,
            0x24 => AssemblyRefProcessor,
            0x25 => AssemblyRefOS,
            0x26 => File,
            0x27 => ExportedType,
            0x28 => ManifestResource,
            0x29 => NestedClass,
            0x2A => GenericParam,
            0x2B => MethodSpec,
            0x2C => GenericParamConstraint,
            0x30 => Document,
            0x31 => MethodDebugInformation,
            0x32 => LocalScope,
            0x33 => LocalVariable,
            0x34 => LocalConstant,
            0x35 => ImportScope,
            0x36 => StateMachineMethod,
            0x37 => CustomDebugInformation,
            // Pseudo-table for ldstr tokens; exists so token_table() can
            // recognise 0x70...... instead of rejecting it as unknown.
            0x70 => UserStrings,
            _ => return None,
        })
    }
}

// ---------------------------------------------------------------------------
// Coded index kinds (ECMA-335 II.24.2.6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodedIndexKind {
    TypeDefOrRef,              // 2 bits
    HasConstant,               // 2
    HasCustomAttribute,        // 5
    HasFieldMarshal,           // 1
    HasDeclSecurity,           // 2
    MemberRefParent,           // 3
    HasSemantics,              // 1
    MethodDefOrRef,            // 1
    MemberForwarded,           // 1
    Implementation,            // 2
    CustomAttributeType, // 3 (tags 2=unused,3=MethodDef,4=MemberRef? actually 3: MethodDef, 4: MemberRef)
    ResolutionScope,     // 2
    TypeOrMethodDef,     // 1
    HasCustomDebugInformation, // 5
}

impl CodedIndexKind {
    pub fn tag_bits(self) -> u32 {
        use CodedIndexKind::*;
        match self {
            TypeDefOrRef => 2,
            HasConstant => 2,
            HasCustomAttribute => 5,
            HasFieldMarshal => 1,
            HasDeclSecurity => 2,
            MemberRefParent => 3,
            HasSemantics => 1,
            MethodDefOrRef => 1,
            MemberForwarded => 1,
            Implementation => 2,
            CustomAttributeType => 3,
            ResolutionScope => 2,
            TypeOrMethodDef => 1,
            HasCustomDebugInformation => 5,
        }
    }

    pub fn tables(self) -> &'static [TableId] {
        use CodedIndexKind::*;
        use TableId::*;
        match self {
            TypeDefOrRef => &[TypeDef, TypeRef, TypeSpec],
            HasConstant => &[Field, Param, Property],
            HasCustomAttribute => &[
                MethodDef,
                Field,
                TypeRef,
                TypeDef,
                Param,
                InterfaceImpl,
                MemberRef,
                Module,
                DeclSecurity,
                Property,
                Event,
                StandAloneSig,
                ModuleRef,
                TypeSpec,
                Assembly,
                AssemblyRef,
                File,
                ExportedType,
                ManifestResource,
                GenericParam,
                GenericParamConstraint,
                MethodSpec,
            ],
            HasFieldMarshal => &[Field, Param],
            HasDeclSecurity => &[TypeDef, MethodDef, Assembly],
            MemberRefParent => &[TypeDef, TypeRef, ModuleRef, MethodDef, TypeSpec],
            HasSemantics => &[Event, Property],
            MethodDefOrRef => &[MethodDef, MemberRef],
            MemberForwarded => &[Field, MethodDef],
            Implementation => &[File, AssemblyRef, ExportedType],
            CustomAttributeType => &[MethodDef, MemberRef], // tags 3 and 4
            ResolutionScope => &[Module, ModuleRef, AssemblyRef, TypeRef],
            TypeOrMethodDef => &[TypeDef, MethodDef],
            HasCustomDebugInformation => &[
                MethodDef,
                Field,
                TypeRef,
                TypeDef,
                Param,
                InterfaceImpl,
                MemberRef,
                Module,
                DeclSecurity,
                Property,
                Event,
                StandAloneSig,
                ModuleRef,
                TypeSpec,
                Assembly,
                AssemblyRef,
                File,
                ExportedType,
                ManifestResource,
                GenericParam,
                GenericParamConstraint,
                MethodSpec,
                Document,
                LocalScope,
                ImportScope,
            ],
        }
    }

    /// Decode a coded value into (table, 1-based rid).
    /// Returns `None` for a tag outside the valid set of the kind — callers
    /// must surface this as a format error instead of silently decoding to a
    /// wrong row (ECMA-335 II.24.2.6).
    pub fn decode(self, value: u32) -> Option<(TableId, u32)> {
        let tag = value & ((1 << self.tag_bits()) - 1);
        let rid = value >> self.tag_bits();
        let tables = self.tables();
        // CustomAttributeType: tags 0,1 unused; 2 -> MethodDef, 3 -> MemberRef
        let table_index = if matches!(self, CodedIndexKind::CustomAttributeType) {
            match tag {
                2 => 0,
                3 => 1,
                _ => return None,
            }
        } else {
            tag as usize
        };
        tables.get(table_index).copied().map(|t| (t, rid))
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

#[inline]
pub fn make_token(table: TableId, rid: u32) -> u32 {
    ((table as u32) << 24) | rid
}

#[inline]
pub fn token_table(token: u32) -> Option<TableId> {
    TableId::from_u8((token >> 24) as u8)
}

#[inline]
pub fn token_rid(token: u32) -> u32 {
    token & 0x00FF_FFFF
}

// ---------------------------------------------------------------------------
// Parsed row records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TypeDefRow {
    pub flags: u32,
    pub name: String,
    pub namespace: String,
    pub extends: (TableId, u32), // TypeDefOrRef coded index, rid 0 = none
    pub field_list: u32,         // 1-based rid into Field (start)
    pub method_list: u32,        // 1-based rid into MethodDef
}

#[derive(Debug, Clone)]
pub struct TypeRefRow {
    pub resolution_scope: (TableId, u32),
    pub name: String,
    pub namespace: String,
}

#[derive(Debug, Clone)]
pub struct FieldRow {
    pub flags: u16,
    pub name: String,
    pub signature: Vec<u8>, // raw blob contents
}

#[derive(Debug, Clone)]
pub struct MethodDefRow {
    pub rva: u32,
    pub impl_flags: u16,
    pub flags: u16,
    pub name: String,
    pub signature: Vec<u8>,
    pub param_list: u32,
}

#[derive(Debug, Clone)]
pub struct ParamRow {
    pub flags: u16,
    pub sequence: u16,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct MemberRefRow {
    pub class: (TableId, u32), // MemberRefParent
    pub name: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct TypeSpecRow {
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MethodSpecRow {
    pub method: (TableId, u32), // MethodDefOrRef
    pub instantiation: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StandAloneSigRow {
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct InterfaceImplRow {
    pub class: u32,                // TypeDef rid
    pub interface: (TableId, u32), // TypeDefOrRef
}

#[derive(Debug, Clone)]
pub struct AssemblyRow {
    pub hash_alg_id: u32,
    pub version: (u16, u16, u16, u16),
    pub flags: u32,
    pub public_key: Vec<u8>,
    pub name: String,
    pub culture: String,
}

#[derive(Debug, Clone)]
pub struct AssemblyRefRow {
    pub version: (u16, u16, u16, u16),
    pub flags: u32,
    pub public_key_or_token: Vec<u8>,
    pub name: String,
    pub culture: String,
    pub hash_value: Vec<u8>,
}
