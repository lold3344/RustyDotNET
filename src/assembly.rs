//! Loaded assembly image: PE + metadata + helper indexes (method cache,
//! method->body resolution, typedef/method enumeration).

use crate::b_cursor::Cursor;
use crate::error::{Error, Result};
use crate::il::MethodBody;
use crate::md_tables::*;
use crate::metadata::MetadataFile;
use crate::pe::PeImage;
use crate::signature::{parse_method_sig, MethodSignature, TypeSig};
use std::collections::HashMap;

pub struct Assembly {
    pub pe: PeImage,
    pub md: MetadataFile,
    /// Cached decoded method bodies by MethodDef rid.
    bodies: HashMap<u32, std::rc::Rc<MethodBody>>,
    /// Assembly display name.
    pub name: String,
    /// Method ranges per typedef, precomputed at load: `method_ranges[td-1]`
    /// is the (inclusive start, exclusive end) rid range of that typedef's
    /// MethodDefs. Turns "which typedef owns this method" from O(typedefs)
    /// per call into O(typedefs) once at load + a fast scan per lookup.
    method_ranges: Vec<(u32, u32)>,
}

impl Assembly {
    pub fn load(path: &str) -> Result<Assembly> {
        let data = std::fs::read(path)?;
        Self::load_bytes(data, path)
    }

    pub fn load_bytes(data: Vec<u8>, display_name: &str) -> Result<Assembly> {
        let pe = PeImage::load(data)?;
        let md = MetadataFile::load(&pe)?;
        // Best-effort assembly display name from the Assembly table.
        let name = if md.rows(TableId::Assembly) > 0 {
            md.assembly_row(&pe, 1)
                .map(|a| a.name)
                .unwrap_or_else(|_| display_name.to_string())
        } else {
            display_name.to_string()
        };
        let method_ranges = compute_method_ranges(&md, &pe)?;
        Ok(Assembly {
            pe,
            md,
            bodies: HashMap::new(),
            name,
            method_ranges,
        })
    }

    pub fn entry_point_token(&self) -> u32 {
        self.pe.cli.entry_point_token
    }

    /// Decode (and cache) a method body by MethodDef rid.
    pub fn method_body(&mut self, methoddef_rid: u32) -> Result<std::rc::Rc<MethodBody>> {
        if let Some(b) = self.bodies.get(&methoddef_rid) {
            return Ok(b.clone());
        }
        let row = self.md.methoddef_row(&self.pe, methoddef_rid)?;
        if row.rva == 0 {
            return Err(Error::unsupported(format!(
                "method {} has no IL body (abstract/pinvoke?)",
                row.name
            )));
        }
        let body = MethodBody::decode(&self.pe, row.rva)?;
        let rc = std::rc::Rc::new(body);
        self.bodies.insert(methoddef_rid, rc.clone());
        Ok(rc)
    }

    pub fn method_sig(&self, methoddef_rid: u32) -> Result<MethodSignature> {
        let row = self.md.methoddef_row(&self.pe, methoddef_rid)?;
        let mut c = Cursor::from_slice(&row.signature);
        parse_method_sig(&mut c)
    }

    pub fn memberref_sig(&self, memberref_rid: u32) -> Result<(String, MemberRefRow)> {
        let row = self.md.memberref_row(&self.pe, memberref_rid)?;
        Ok((row.name.clone(), row))
    }

    /// Ordered list of methods declared by a typedef (rids into MethodDef).
    pub fn typedef_methods(&self, typedef_rid: u32) -> Result<Vec<u32>> {
        let (start, end) = self
            .method_ranges
            .get((typedef_rid - 1) as usize)
            .copied()
            .ok_or_else(|| Error::fmt_err(format!("typedef rid {typedef_rid} out of range")))?;
        Ok((start..end).collect())
    }

    /// The typedef (rid) that declares `method_rid`, or None. O(typedefs)
    /// scan over precomputed ranges — no row re-parsing on the hot path.
    pub fn typedef_of_method(&self, method_rid: u32) -> Option<u32> {
        self.method_ranges
            .iter()
            .position(|&(s, e)| method_rid >= s && method_rid < e)
            .map(|i| i as u32 + 1)
    }

    /// Ordered list of fields declared by a typedef (rids into Field).
    pub fn typedef_fields(&self, typedef_rid: u32) -> Result<Vec<u32>> {
        let row = self.md.typedef_row(&self.pe, typedef_rid)?;
        let total = self.md.rows(TableId::Field);
        let next_td = typedef_rid + 1;
        let end = if next_td <= self.md.rows(TableId::TypeDef) {
            self.md.typedef_row(&self.pe, next_td)?.field_list
        } else {
            total + 1
        };
        let range = checked_rid_range(row.field_list, end, total, "field_list")?;
        Ok(range.collect())
    }

    /// Find a typedef rid by fully-qualified name.
    pub fn find_typedef_by_fullname(&self, fullname: &str) -> Option<u32> {
        let (ns, name) = match fullname.rfind('.') {
            Some(dot) => (&fullname[..dot], &fullname[dot + 1..]),
            None => ("", fullname),
        };
        self.md.find_typedef(&self.pe, ns, name).ok().flatten()
    }

    /// Find a method within a typedef by name (first match).
    pub fn find_method(&self, typedef_rid: u32, name: &str) -> Result<Option<u32>> {
        for m in self.typedef_methods(typedef_rid)? {
            let row = self.md.methoddef_row(&self.pe, m)?;
            if row.name == name {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// Find a method within a typedef by name AND signature — used when
    /// resolving MemberRefs so overloads are not confused.
    pub fn find_method_by_sig(
        &self,
        typedef_rid: u32,
        name: &str,
        sig: &MethodSignature,
    ) -> Result<Option<u32>> {
        for m in self.typedef_methods(typedef_rid)? {
            let row = self.md.methoddef_row(&self.pe, m)?;
            if row.name != name {
                continue;
            }
            let mut c = Cursor::from_slice(&row.signature);
            if let Ok(ms) = parse_method_sig(&mut c) {
                if ms.param_count == sig.param_count && ms.param_types == sig.param_types {
                    return Ok(Some(m));
                }
            }
        }
        Ok(None)
    }

    /// A `#US` user-string heap entry (operand of `ldstr`).
    pub fn read_user_string(&self, token: u32) -> Result<String> {
        let idx = token & 0x00FF_FFFF;
        self.md.heap_us_string(&self.pe, idx)
    }
}

/// Precompute the (start, end-exclusive) MethodDef rid range of each typedef,
/// validating the `method_list` chain along the way (malformed files can
/// carry rid 0 or inverted ranges).
fn compute_method_ranges(md: &MetadataFile, pe: &PeImage) -> Result<Vec<(u32, u32)>> {
    let tds = md.rows(TableId::TypeDef);
    let total = md.rows(TableId::MethodDef);
    let mut ranges = Vec::with_capacity(tds as usize);
    for td in 1..=tds {
        let row = md.typedef_row(pe, td)?;
        let end = if td < tds {
            md.typedef_row(pe, td + 1)?.method_list
        } else {
            total + 1
        };
        let r = checked_rid_range(row.method_list, end, total, "method_list")?;
        ranges.push((r.start, r.end));
    }
    Ok(ranges)
}

/// Validate a `*_list`-style rid range from a malformed-resistant viewpoint:
/// per spec lists are 1-based and monotonically non-decreasing. A malformed
/// file can contain 0 or a start beyond the table — fail loudly instead of
/// producing a wild `0..end` or an inverted range.
fn checked_rid_range(
    start: u32,
    end: u32,
    table_rows: u32,
    what: &str,
) -> Result<std::ops::Range<u32>> {
    let max = table_rows + 1;
    if start == 0 || end == 0 {
        return Err(Error::fmt_err(format!("{what} rid 0 is not valid")));
    }
    if start > max || end > max {
        return Err(Error::fmt_err(format!(
            "{what} range {start}..{end} out of table ({table_rows} rows)"
        )));
    }
    if start > end {
        return Err(Error::fmt_err(format!(
            "{what} range inverted: {start}..{end}"
        )));
    }
    Ok(start..end)
}

// ---------------------------------------------------------------------------
// Runtime types / vtables
// ---------------------------------------------------------------------------

/// Fully qualified type identity inside this assembly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeRefId {
    pub namespace: String,
    pub name: String,
}

impl TypeRefId {
    pub fn from_fullname(full: &str) -> TypeRefId {
        match full.rfind('.') {
            Some(d) => TypeRefId {
                namespace: full[..d].to_string(),
                name: full[d + 1..].to_string(),
            },
            None => TypeRefId {
                namespace: String::new(),
                name: full.to_string(),
            },
        }
    }
    pub fn fullname(&self) -> String {
        if self.namespace.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.namespace, self.name)
        }
    }
}

pub struct RuntimeType {
    pub id: TypeRefId,
    /// rid into TypeDef, if the type is defined in this assembly.
    pub typedef_rid: Option<u32>,
    /// Field tokens (Field table rid) in declaration order, flattened including
    /// inherited fields (parents first).
    pub instance_fields: Vec<u32>,
    /// Field tokens for statics (subset of the typedef's fields).
    pub static_fields: Vec<u32>,
    /// vtable: (declaring typedef rid, MethodDef rid) in virtual slot order.
    pub vtable: Vec<(u32, u32)>,
    /// Direct base type (None for System.Object and interfaces).
    pub base: Option<TypeRefId>,
    /// Is a value type (extends System.ValueType or is an enum).
    pub is_value_type: bool,
}

/// Loaded type universe for one assembly.
pub struct TypeSpace {
    pub types_by_typedef: HashMap<u32, std::rc::Rc<RuntimeType>>,
    pub types_by_name: HashMap<String, std::rc::Rc<RuntimeType>>,
}

impl TypeSpace {
    pub fn new() -> TypeSpace {
        TypeSpace {
            types_by_typedef: HashMap::new(),
            types_by_name: HashMap::new(),
        }
    }

    /// Get or build a RuntimeType by TypeDef rid.
    pub fn require(&mut self, asm: &Assembly, typedef_rid: u32) -> Result<std::rc::Rc<RuntimeType>> {
        if let Some(t) = self.types_by_typedef.get(&typedef_rid) {
            return Ok(t.clone());
        }
        let row = asm.md.typedef_row(&asm.pe, typedef_rid)?;
        let id = TypeRefId {
            namespace: row.namespace.clone(),
            name: row.name.clone(),
        };

        // Resolve base type.
        let (base_id, base_typedef_rid) = resolve_extends(asm, &row)?;
        let base_is_value_type = base_id
            .as_ref()
            .map(|b| b.fullname() == "System.ValueType" || b.fullname() == "System.Enum")
            .unwrap_or(false);
        let is_value_type = base_is_value_type;

        let base_type: Option<std::rc::Rc<RuntimeType>> = match base_typedef_rid {
            Some(r) if r != typedef_rid => Some(self.require(asm, r)?),
            _ => None,
        };

        // Fields: parents first, then own (instance), tracking statics.
        let mut instance_fields: Vec<u32> = base_type
            .as_ref()
            .map(|b| b.instance_fields.clone())
            .unwrap_or_default();
        let mut static_fields: Vec<u32> = base_type
            .as_ref()
            .map(|b| b.static_fields.clone())
            .unwrap_or_default();
        for frid in asm.typedef_fields(typedef_rid)? {
            let f = asm.md.field_row(&asm.pe, frid)?;
            const FIELD_STATIC: u16 = 0x0010;
            if f.flags & FIELD_STATIC != 0 {
                static_fields.push(frid);
            } else {
                instance_fields.push(frid);
            }
        }

        // vtable: base's vtable, overridden slots replaced; new virtuals appended.
        let mut vtable: Vec<(u32, u32)> = base_type
            .as_ref()
            .map(|b| b.vtable.clone())
            .unwrap_or_default();
        const METHOD_VIRTUAL: u16 = 0x0040;
        const METHOD_NEWSLOT: u16 = 0x0100;
        for mrid in asm.typedef_methods(typedef_rid)? {
            let md = asm.md.methoddef_row(&asm.pe, mrid)?;
            if md.flags & METHOD_VIRTUAL == 0 {
                continue;
            }
            if md.flags & METHOD_NEWSLOT != 0 {
                vtable.push((typedef_rid, mrid));
            } else {
                // An override replaces the base slot with the same name AND
                // signature — matching by name alone breaks on overloaded
                // virtuals.
                let mut placed = false;
                for slot in vtable.iter_mut() {
                    let (_, base_mrid) = *slot;
                    let base_md = asm.md.methoddef_row(&asm.pe, base_mrid)?;
                    if base_md.name == md.name
                        && signatures_match(&base_md.signature, &md.signature)
                    {
                        *slot = (typedef_rid, mrid);
                        placed = true;
                        break;
                    }
                }
                if !placed {
                    vtable.push((typedef_rid, mrid));
                }
            }
        }

        let rt = std::rc::Rc::new(RuntimeType {
            id: id.clone(),
            typedef_rid: Some(typedef_rid),
            instance_fields,
            static_fields,
            vtable,
            base: base_id,
            is_value_type,
        });
        self.types_by_typedef.insert(typedef_rid, rt.clone());
        self.types_by_name.insert(id.fullname(), rt.clone());
        Ok(rt)
    }

    pub fn lookup_by_name(&self, fullname: &str) -> Option<std::rc::Rc<RuntimeType>> {
        self.types_by_name.get(fullname).cloned()
    }
}

/// Compare two raw method signature blobs for override compatibility:
/// calling convention (incl. HASTHIS), generic arity, parameter count and
/// parameter types must match. Unparseable signatures compare as "different"
/// rather than silently equal.
fn signatures_match(a: &[u8], b: &[u8]) -> bool {
    fn params_of(sig: &[u8]) -> Option<(u8, u32, Vec<TypeSig>)> {
        let mut c = Cursor::from_slice(sig);
        let s = parse_method_sig(&mut c).ok()?;
        let cc = s.calling_convention
            | ((s.has_this as u8) << 5)
            | ((s.explicit_this as u8) << 6);
        Some((cc, s.param_count, s.param_types))
    }
    match (params_of(a), params_of(b)) {
        (Some((ca, pa, ta)), Some((cb, pb, tb))) => ca == cb && pa == pb && ta == tb,
        _ => false,
    }
}

fn resolve_extends(asm: &Assembly, row: &TypeDefRow) -> Result<(Option<TypeRefId>, Option<u32>)> {
    let (table, rid) = row.extends;
    if rid == 0 {
        return Ok((None, None));
    }
    match table {
        TableId::TypeDef => {
            let td = asm.md.typedef_row(&asm.pe, rid)?;
            Ok((
                Some(TypeRefId {
                    namespace: td.namespace,
                    name: td.name,
                }),
                Some(rid),
            ))
        }
        TableId::TypeRef => {
            let tr = asm.md.typeref_row(&asm.pe, rid)?;
            Ok((
                Some(TypeRefId {
                    namespace: tr.namespace,
                    name: tr.name,
                }),
                None,
            ))
        }
        _ => Ok((None, None)),
    }
}

impl RuntimeType {
    /// Index of a field (Field rid) within the (flattened) instance layout.
    pub fn instance_slot_of(&self, field_rid: u32) -> Option<usize> {
        self.instance_fields.iter().position(|&f| f == field_rid)
    }
    /// Index of a static field within the global statics table handled by the VM.
    pub fn static_slot_of(&self, field_rid: u32) -> Option<usize> {
        self.static_fields.iter().position(|&f| f == field_rid)
    }
}
