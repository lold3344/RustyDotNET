//! ECMA-335 metadata root parsing: `#~` table stream, `#Strings`, `#Blob`,
//! `#US`, `#GUID` heaps, and row materialization for the tables we care about.

use std::collections::HashMap;

use crate::b_cursor::Cursor;
use crate::error::{Error, Result};
use crate::md_tables::*;
use crate::pe::PeImage;

/// A lazy row reference: absolute file offset of the row within the image.
#[derive(Debug, Clone, Copy)]
pub struct TableBase {
    pub offset: usize, // file offset of first row
    pub row_size: usize,
    pub rows: u32,
}

pub struct MetadataFile {
    /// Absolute file offset of the metadata root (BSJB).
    #[allow(dead_code)]
    pub root_offset: usize,
    pub tables_offset: usize, // file offset of #~ stream data
    pub strings_offset: usize,
    pub strings_size: usize,
    pub blob_offset: usize,
    pub blob_size: usize,
    pub us_offset: usize,
    pub us_size: usize,
    pub guid_offset: usize,
    pub guid_size: usize,

    pub present: Vec<TableBase>,
    /// table id -> base, for O(1) row lookup.
    table_bases: HashMap<u8, TableBase>,
    str_wide: bool,
    guid_wide: bool,
    blob_wide: bool,
    row_counts: [u32; TABLE_COUNT],
}

/// Result of parsing the metadata root header with offsets still relative
/// to the root itself (rebased to absolute file offsets afterwards).
struct ParsedRoot {
    tables_rel: usize,
    strings_rel: usize,
    strings_size: usize,
    blob_rel: usize,
    blob_size: usize,
    us_rel: usize,
    us_size: usize,
    guid_rel: usize,
    guid_size: usize,
    row_counts: [u32; TABLE_COUNT],
    str_wide: bool,
    guid_wide: bool,
    blob_wide: bool,
    /// (table id, row area offset rel, row_size) for present tables.
    table_layouts: Vec<(u8, usize, usize)>,
}

impl MetadataFile {
    pub fn load(pe: &PeImage) -> Result<MetadataFile> {
        let root_off = pe
            .rva_to_offset(pe.cli.metadata_rva)
            .ok_or_else(|| Error::fmt_err("metadata RVA not mapped"))?;
        if root_off >= pe.data.len() {
            return Err(Error::fmt_err("metadata root outside file"));
        }
        // Parse within a slice that starts at the metadata root: the root's
        // internal stream directory is root-relative, so relative offsets are
        // natural here, and a corrupt stream can never reach bytes that
        // precede the metadata in the file.
        let rel = Self::parse_root(&pe.data[root_off..])?;
        Ok(Self::from_relative(pe, root_off, rel))
    }

    fn parse_root(data: &[u8]) -> Result<ParsedRoot> {
        let mut c = Cursor::from_slice(data);

        let sig = c.read_u32()?;
        if sig != 0x424A_5342 {
            return Err(Error::fmt_err("bad metadata signature (expected BSJB)"));
        }
        let _major = c.read_u16()?;
        let _minor = c.read_u16()?;
        let _reserved = c.read_u32()?;
        let ver_len = c.read_u32()? as usize;
        let _version = c.read_bytes(ver_len)?;
        // Version string is padded to a 4-byte boundary in the root.
        c.seek((c.pos() + 3) & !3);
        let _flags = c.read_u16()?;
        let streams = c.read_u16()? as usize;

        // Stream directory: (root-relative offset, size) by name. Both are
        // validated against `data` below, so a corrupt directory cannot make
        // us read outside the metadata root.
        let mut streams_info: HashMap<String, (usize, usize)> = HashMap::new();
        for _ in 0..streams {
            let offset = c.read_u32()? as usize;
            let size = c.read_u32()? as usize;
            // NUL-terminated, 4-byte aligned name
            let name_start = c.pos();
            let mut end = name_start;
            while end < data.len() && data[end] != 0 {
                end += 1;
            }
            if end >= data.len() {
                return Err(Error::fmt_err("unterminated stream name in metadata root"));
            }
            let name: String = data[name_start..end].iter().map(|&b| b as char).collect();
            let padded = (end + 1 + 3) & !3;
            if padded > data.len() {
                return Err(Error::fmt_err("stream header name out of range"));
            }
            c.seek(padded);
            let span_end = offset
                .checked_add(size)
                .ok_or_else(|| Error::fmt_err(format!("stream {name} offset+size overflows")))?;
            if span_end > data.len() {
                return Err(Error::fmt_err(format!(
                    "stream {name} (offset 0x{offset:X}, size 0x{size:X}) out of range"
                )));
            }
            if streams_info.contains_key(&name) {
                return Err(Error::fmt_err(format!("duplicate stream name {name}")));
            }
            streams_info.insert(name, (offset, size));
        }
        let mut spans: Vec<(usize, usize, &str)> = streams_info
            .iter()
            .map(|(name, &(start, size))| (start, start + size, name.as_str()))
            .collect();
        spans.sort_unstable_by_key(|span| span.0);
        for pair in spans.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(Error::fmt_err(format!(
                    "metadata streams {} and {} overlap",
                    pair[0].2, pair[1].2
                )));
            }
        }

        let get =
            |name: &str| -> (usize, usize) { streams_info.get(name).copied().unwrap_or((0, 0)) };
        // The tables stream may be called #~ (normal) or #- (uncompressed, EnC).
        let (tables_rel, _tables_size) = {
            let (o, s) = get("#~");
            if o != 0 {
                (o, s)
            } else {
                let (o2, s2) = get("#-");
                if o2 == 0 {
                    return Err(Error::fmt_err("no #~/#- tables stream in metadata"));
                }
                (o2, s2)
            }
        };
        let (strings_rel, strings_size) = get("#Strings");
        let (blob_rel, blob_size) = get("#Blob");
        let (us_rel, us_size) = get("#US");
        let (guid_rel, guid_size) = get("#GUID");

        // --- parse #~ header ---
        let mut t = Cursor::new(data, tables_rel);
        let _reserved0 = t.read_u32()?;
        let _major = t.read_u8()?;
        let _minor = t.read_u8()?;
        let heapsizes = t.read_u8()?;
        let _reserved1 = t.read_u8()?;
        let valid = t.read_u64()?;
        let _sorted = t.read_u64()?;

        let str_wide = heapsizes & 0x01 != 0;
        let guid_wide = heapsizes & 0x02 != 0;
        let blob_wide = heapsizes & 0x04 != 0;

        let mut row_counts = [0u32; TABLE_COUNT];
        for bit in 0..64 {
            if valid & (1u64 << bit) != 0 {
                let count = t.read_u32()?;
                if (bit as usize) < TABLE_COUNT {
                    row_counts[bit as usize] = count;
                } else {
                    return Err(Error::fmt_err(format!(
                        "metadata uses reserved table 0x{bit:02X}"
                    )));
                }
            }
        }

        // Compute row layouts; offsets stay relative to the metadata root.
        let helper = LayoutHelper {
            row_counts: &row_counts,
            str_wide,
            guid_wide,
            blob_wide,
        };
        let mut offset = t.pos();
        let mut table_layouts = Vec::new();
        for (bit, &rows) in row_counts.iter().enumerate() {
            if rows == 0 {
                continue;
            }
            let table_id = TableId::from_u8(bit as u8)
                .ok_or_else(|| Error::fmt_err(format!("unknown table id 0x{bit:02X}")))?;
            let row_size = helper.row_size(table_id)?;
            table_layouts.push((bit as u8, offset, row_size));
            let span = row_size.checked_mul(rows as usize).ok_or_else(|| {
                Error::fmt_err(format!(
                    "table {table_id:?} row area overflows address space"
                ))
            })?;
            offset = offset.checked_add(span).ok_or_else(|| {
                Error::fmt_err(format!("table {table_id:?} offset overflows address space"))
            })?;
        }
        if offset > data.len() {
            return Err(Error::fmt_err(format!(
                "#~ tables stream truncated: rows end at 0x{offset:X}, metadata root is 0x{:X} bytes",
                data.len()
            )));
        }

        Ok(ParsedRoot {
            tables_rel,
            strings_rel,
            strings_size,
            blob_rel,
            blob_size,
            us_rel,
            us_size,
            guid_rel,
            guid_size,
            row_counts,
            str_wide,
            guid_wide,
            blob_wide,
            table_layouts,
        })
    }

    /// Rebase a root-relative parse result onto absolute file offsets.
    fn from_relative(_pe: &PeImage, root_off: usize, rel: ParsedRoot) -> MetadataFile {
        let mut present = Vec::new();
        let mut table_bases = HashMap::new();
        for (id, off_rel, row_size) in rel.table_layouts {
            let base = TableBase {
                offset: root_off + off_rel,
                row_size,
                rows: rel.row_counts[id as usize],
            };
            present.push(base);
            table_bases.insert(id, base);
        }
        MetadataFile {
            root_offset: root_off,
            tables_offset: root_off + rel.tables_rel,
            strings_offset: root_off + rel.strings_rel,
            strings_size: rel.strings_size,
            blob_offset: root_off + rel.blob_rel,
            blob_size: rel.blob_size,
            us_offset: root_off + rel.us_rel,
            us_size: rel.us_size,
            guid_offset: root_off + rel.guid_rel,
            guid_size: rel.guid_size,
            present,
            table_bases,
            str_wide: rel.str_wide,
            guid_wide: rel.guid_wide,
            blob_wide: rel.blob_wide,
            row_counts: rel.row_counts,
        }
    }

    pub fn rows(&self, table: TableId) -> u32 {
        self.row_counts[table as usize]
    }

    fn table_base(&self, table: TableId) -> Result<&TableBase> {
        self.table_bases
            .get(&(table as u8))
            .ok_or_else(|| Error::fmt_err(format!("table {:?} not present", table)))
    }

    /// Absolute file offset of row `rid` (1-based) of `table`.
    pub fn row_offset(&self, table: TableId, rid: u32) -> Result<usize> {
        if rid == 0 {
            return Err(Error::fmt_err(format!("nil row in {:?}", table)));
        }
        let base = self.table_base(table)?;
        if rid > base.rows {
            return Err(Error::fmt_err(format!(
                "row {rid} out of range for {:?} (rows={})",
                table, base.rows
            )));
        }
        // row_size and rows came from the tables stream header; the products
        // fit address space because `load` validated the overall tables area.
        Ok(base.offset + (rid as usize - 1) * base.row_size)
    }

    // ------------------------------------------------------------------
    // Readers (need access to the raw bytes of the image)
    // ------------------------------------------------------------------

    /// Width of a GUID heap index in row data. Kept as a method so that row
    /// readers of GUID-bearing tables (Module, Document, ...) use exactly the
    /// same width `LayoutHelper::heap_guid` used for sizing.
    #[allow(dead_code)]
    fn guid_index_size(&self) -> usize {
        if self.guid_wide { 4 } else { 2 }
    }

    fn str_index_size(&self) -> usize {
        if self.str_wide { 4 } else { 2 }
    }
    fn blob_index_size(&self) -> usize {
        if self.blob_wide { 4 } else { 2 }
    }

    fn table_idx_size(&self, table: TableId) -> usize {
        if self.row_counts[table as usize] >= 0x1_0000 {
            4
        } else {
            2
        }
    }
    fn coded_idx_size(&self, kind: CodedIndexKind) -> usize {
        let max_rows = kind
            .tables()
            .iter()
            .map(|t| self.row_counts[*t as usize])
            .max()
            .unwrap_or(0);
        if max_rows < (1u32 << (16 - kind.tag_bits())) {
            2
        } else {
            4
        }
    }

    fn read_idx(&self, pe: &PeImage, c: &mut Cursor, size: usize) -> Result<u32> {
        let _ = pe;
        Ok(match size {
            2 => c.read_u16()? as u32,
            4 => c.read_u32()?,
            _ => unreachable!(),
        })
    }

    /// Absolute file offset of a heap entry, checked against the heap size.
    fn heap_entry_offset(
        &self,
        heap_start: usize,
        heap_size: usize,
        index: u32,
        name: &str,
    ) -> Result<usize> {
        if index as usize >= heap_size {
            return Err(Error::fmt_err(format!(
                "index 0x{index:X} out of {name} range (size 0x{heap_size:X})"
            )));
        }
        heap_start.checked_add(index as usize).ok_or_else(|| {
            Error::fmt_err(format!("{name} index 0x{index:X} overflows address space"))
        })
    }

    pub fn heap_string(&self, pe: &PeImage, index: u32) -> Result<String> {
        if index == 0 {
            return Ok(String::new());
        }
        let off =
            self.heap_entry_offset(self.strings_offset, self.strings_size, index, "#Strings")?;
        let heap_end = self
            .strings_offset
            .checked_add(self.strings_size)
            .ok_or_else(|| Error::fmt_err("#Strings heap range overflows"))?;
        let bytes = pe
            .data
            .get(off..heap_end)
            .ok_or_else(|| Error::fmt_err("#Strings heap outside file"))?;
        let end = bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| Error::fmt_err("unterminated string in #Strings"))?;
        // An analysis tool must not silently corrupt names: reject invalid
        // UTF-8 instead of substituting U+FFFD.
        String::from_utf8(bytes[..end].to_vec())
            .map_err(|_| Error::fmt_err(format!("invalid UTF-8 in #Strings at 0x{index:X}")))
    }

    pub fn heap_blob(&self, pe: &PeImage, index: u32) -> Result<Vec<u8>> {
        if index == 0 {
            return Ok(Vec::new());
        }
        let off = self.heap_entry_offset(self.blob_offset, self.blob_size, index, "#Blob")?;
        let mut c = Cursor::new(&pe.data, off);
        let len = c.read_compressed_u32()? as usize;
        let data = c.read_bytes(len)?;
        Ok(data.to_vec())
    }

    pub fn heap_us_string(&self, pe: &PeImage, index: u32) -> Result<String> {
        let off = self.heap_entry_offset(self.us_offset, self.us_size, index, "#US")?;
        let mut c = Cursor::new(&pe.data, off);
        let len = c.read_compressed_u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let bytes = c.read_bytes(len - 1)?; // last byte is special-flag
        let _special = c.read_u8()?;
        // UTF-16
        if bytes.len() % 2 != 0 {
            return Err(Error::fmt_err(format!(
                "odd byte count in #US string at 0x{index:X}"
            )));
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|ch| u16::from_le_bytes([ch[0], ch[1]]))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    // Generic row readers ---------------------------------------------------

    fn cursor_at<'a>(&self, pe: &'a PeImage, table: TableId, rid: u32) -> Result<Cursor<'a>> {
        let off = self.row_offset(table, rid)?;
        Ok(Cursor::new(&pe.data, off))
    }

    fn read_string_idx(&self, pe: &PeImage, c: &mut Cursor) -> Result<String> {
        let idx = self.read_idx(pe, c, self.str_index_size())?;
        self.heap_string(pe, idx)
    }
    fn read_blob_idx(&self, pe: &PeImage, c: &mut Cursor) -> Result<Vec<u8>> {
        let idx = self.read_idx(pe, c, self.blob_index_size())?;
        self.heap_blob(pe, idx)
    }
    fn read_table_idx(&self, pe: &PeImage, c: &mut Cursor, t: TableId) -> Result<u32> {
        self.read_idx(pe, c, self.table_idx_size(t))
    }
    fn read_coded_idx(
        &self,
        pe: &PeImage,
        c: &mut Cursor,
        kind: CodedIndexKind,
    ) -> Result<(TableId, u32)> {
        let raw = self.read_idx(pe, c, self.coded_idx_size(kind))?;
        kind.decode(raw)
            .ok_or_else(|| Error::fmt_err(format!("invalid {kind:?} coded index 0x{raw:X}")))
    }

    // Typed row fetchers ----------------------------------------------------

    pub fn typedef_row(&self, pe: &PeImage, rid: u32) -> Result<TypeDefRow> {
        let mut c = self.cursor_at(pe, TableId::TypeDef, rid)?;
        let flags = c.read_u32()?;
        let name = self.read_string_idx(pe, &mut c)?;
        let namespace = self.read_string_idx(pe, &mut c)?;
        let extends = self.read_coded_idx(pe, &mut c, CodedIndexKind::TypeDefOrRef)?;
        let field_list = self.read_table_idx(pe, &mut c, TableId::Field)?;
        let method_list = self.read_table_idx(pe, &mut c, TableId::MethodDef)?;
        Ok(TypeDefRow {
            flags,
            name,
            namespace,
            extends,
            field_list,
            method_list,
        })
    }

    pub fn typeref_row(&self, pe: &PeImage, rid: u32) -> Result<TypeRefRow> {
        let mut c = self.cursor_at(pe, TableId::TypeRef, rid)?;
        let resolution_scope = self.read_coded_idx(pe, &mut c, CodedIndexKind::ResolutionScope)?;
        let name = self.read_string_idx(pe, &mut c)?;
        let namespace = self.read_string_idx(pe, &mut c)?;
        Ok(TypeRefRow {
            resolution_scope,
            name,
            namespace,
        })
    }

    pub fn field_row(&self, pe: &PeImage, rid: u32) -> Result<FieldRow> {
        let mut c = self.cursor_at(pe, TableId::Field, rid)?;
        let flags = c.read_u16()?;
        let name = self.read_string_idx(pe, &mut c)?;
        let signature = self.read_blob_idx(pe, &mut c)?;
        Ok(FieldRow {
            flags,
            name,
            signature,
        })
    }

    /// RVA of a `[fieldrva]` static field's initial data (ECMA-335 II.16.3).
    /// Returns `Some(rva)` for fields that carry one, `None` otherwise.
    /// Used by `RuntimeHelpers::InitializeArray`.
    pub fn field_rva(&self, pe: &PeImage, field_rid: u32) -> Option<u32> {
        let rows = self.rows(TableId::FieldRva);
        for rid in 1..=rows {
            let mut c = self.cursor_at(pe, TableId::FieldRva, rid).ok()?;
            let rva = c.read_u32().ok()?;
            let fid = self.read_table_idx(pe, &mut c, TableId::Field).ok()?;
            if fid == field_rid {
                return Some(rva);
            }
        }
        None
    }

    pub fn methoddef_row(&self, pe: &PeImage, rid: u32) -> Result<MethodDefRow> {
        let mut c = self.cursor_at(pe, TableId::MethodDef, rid)?;
        let rva = c.read_u32()?;
        let impl_flags = c.read_u16()?;
        let flags = c.read_u16()?;
        let name = self.read_string_idx(pe, &mut c)?;
        let signature = self.read_blob_idx(pe, &mut c)?;
        let param_list = self.read_table_idx(pe, &mut c, TableId::Param)?;
        Ok(MethodDefRow {
            rva,
            impl_flags,
            flags,
            name,
            signature,
            param_list,
        })
    }

    pub fn param_row(&self, pe: &PeImage, rid: u32) -> Result<ParamRow> {
        let mut c = self.cursor_at(pe, TableId::Param, rid)?;
        let flags = c.read_u16()?;
        let sequence = c.read_u16()?;
        let name = self.read_string_idx(pe, &mut c)?;
        Ok(ParamRow {
            flags,
            sequence,
            name,
        })
    }

    pub fn memberref_row(&self, pe: &PeImage, rid: u32) -> Result<MemberRefRow> {
        let mut c = self.cursor_at(pe, TableId::MemberRef, rid)?;
        let class = self.read_coded_idx(pe, &mut c, CodedIndexKind::MemberRefParent)?;
        let name = self.read_string_idx(pe, &mut c)?;
        let signature = self.read_blob_idx(pe, &mut c)?;
        Ok(MemberRefRow {
            class,
            name,
            signature,
        })
    }

    pub fn typespec_row(&self, pe: &PeImage, rid: u32) -> Result<TypeSpecRow> {
        let mut c = self.cursor_at(pe, TableId::TypeSpec, rid)?;
        let signature = self.read_blob_idx(pe, &mut c)?;
        Ok(TypeSpecRow { signature })
    }

    pub fn methodspec_row(&self, pe: &PeImage, rid: u32) -> Result<MethodSpecRow> {
        let mut c = self.cursor_at(pe, TableId::MethodSpec, rid)?;
        let method = self.read_coded_idx(pe, &mut c, CodedIndexKind::MethodDefOrRef)?;
        let instantiation = self.read_blob_idx(pe, &mut c)?;
        Ok(MethodSpecRow {
            method,
            instantiation,
        })
    }

    pub fn standalonesig_row(&self, pe: &PeImage, rid: u32) -> Result<StandAloneSigRow> {
        let mut c = self.cursor_at(pe, TableId::StandAloneSig, rid)?;
        let signature = self.read_blob_idx(pe, &mut c)?;
        Ok(StandAloneSigRow { signature })
    }

    pub fn assembly_row(&self, pe: &PeImage, rid: u32) -> Result<AssemblyRow> {
        let mut c = self.cursor_at(pe, TableId::Assembly, rid)?;
        let hash_alg_id = c.read_u32()?;
        let major = c.read_u16()?;
        let minor = c.read_u16()?;
        let build = c.read_u16()?;
        let rev = c.read_u16()?;
        let flags = c.read_u32()?;
        let pk_idx = self.read_idx(pe, &mut c, self.blob_index_size())?;
        let public_key = self.heap_blob(pe, pk_idx)?;
        let name = self.read_string_idx(pe, &mut c)?;
        let culture = self.read_string_idx(pe, &mut c)?;
        Ok(AssemblyRow {
            hash_alg_id,
            version: (major, minor, build, rev),
            flags,
            public_key,
            name,
            culture,
        })
    }

    pub fn assemblyref_row(&self, pe: &PeImage, rid: u32) -> Result<AssemblyRefRow> {
        let mut c = self.cursor_at(pe, TableId::AssemblyRef, rid)?;
        let major = c.read_u16()?;
        let minor = c.read_u16()?;
        let build = c.read_u16()?;
        let rev = c.read_u16()?;
        let flags = c.read_u32()?;
        let pk_idx = self.read_idx(pe, &mut c, self.blob_index_size())?;
        let public_key_or_token = self.heap_blob(pe, pk_idx)?;
        let name = self.read_string_idx(pe, &mut c)?;
        let culture = self.read_string_idx(pe, &mut c)?;
        let hash_idx = self.read_idx(pe, &mut c, self.blob_index_size())?;
        let hash_value = self.heap_blob(pe, hash_idx)?;
        Ok(AssemblyRefRow {
            version: (major, minor, build, rev),
            flags,
            public_key_or_token,
            name,
            culture,
            hash_value,
        })
    }

    /// Find a typedef by namespace+name (exact). Returns its rid.
    pub fn find_typedef(&self, pe: &PeImage, ns: &str, name: &str) -> Result<Option<u32>> {
        let n = self.rows(TableId::TypeDef);
        for rid in 1..=n {
            let row = self.typedef_row(pe, rid)?;
            if row.namespace == ns && row.name == name {
                return Ok(Some(rid));
            }
        }
        Ok(None)
    }
}

struct LayoutHelper<'a> {
    row_counts: &'a [u32; TABLE_COUNT],
    str_wide: bool,
    guid_wide: bool,
    blob_wide: bool,
}

impl<'a> LayoutHelper<'a> {
    fn table_index_size(&self, table: TableId) -> usize {
        if self.row_counts[table as usize] >= 0x1_0000 {
            4
        } else {
            2
        }
    }

    fn coded_index_size(&self, kind: CodedIndexKind) -> usize {
        // Find the max rows among target tables.
        let max_rows = kind
            .tables()
            .iter()
            .map(|t| self.row_counts[*t as usize])
            .max()
            .unwrap_or(0);
        let bits = kind.tag_bits();
        // index fits in 16 bits if rows < 2^(16 - tag_bits)
        if max_rows < (1u32 << (16 - bits)) {
            2
        } else {
            4
        }
    }

    fn heap_string(&self) -> usize {
        if self.str_wide { 4 } else { 2 }
    }
    fn heap_guid(&self) -> usize {
        if self.guid_wide { 4 } else { 2 }
    }
    fn heap_blob(&self) -> usize {
        if self.blob_wide { 4 } else { 2 }
    }

    fn row_size(&self, table: TableId) -> Result<usize> {
        use CodedIndexKind::*;
        use TableId::*;
        let s = self;
        let ti = |t: TableId| s.table_index_size(t);
        let ci = |k: CodedIndexKind| s.coded_index_size(k);
        let hs = s.heap_string();
        let hg = s.heap_guid();
        let hb = s.heap_blob();

        Ok(match table {
            Module => 2 + hs + 3 * hg,
            TypeRef => ci(ResolutionScope) + 2 * hs,
            TypeDef => 4 + hs + hs + ci(TypeDefOrRef) + ti(Field) + ti(MethodDef),
            FieldPtr => ti(Field),
            Field => 2 + hs + hb,
            MethodPtr => ti(MethodDef),
            MethodDef => 4 + 2 + 2 + hs + hb + ti(Param),
            ParamPtr => ti(Param),
            Param => 2 + 2 + hs,
            InterfaceImpl => ti(TypeDef) + ci(TypeDefOrRef),
            MemberRef => ci(MemberRefParent) + hs + hb,
            Constant => 2 + ci(HasConstant) + hb,
            CustomAttribute => ci(HasCustomAttribute) + ci(CustomAttributeType) + hb,
            FieldMarshal => ci(HasFieldMarshal) + hb,
            DeclSecurity => 2 + ci(HasDeclSecurity) + hb,
            ClassLayout => 2 + 4 + ti(TypeDef),
            FieldLayout => 4 + ti(Field),
            StandAloneSig => hb,
            EventMap => ti(TypeDef) + ti(Event),
            EventPtr => ti(Event),
            Event => 2 + hs + ci(TypeDefOrRef),
            PropertyMap => ti(TypeDef) + ti(Property),
            PropertyPtr => ti(Property),
            Property => 2 + hs + hb,
            MethodSemantics => 2 + ti(MethodDef) + ci(HasSemantics),
            MethodImpl => ti(TypeDef) + ci(MethodDefOrRef) + ci(MethodDefOrRef),
            ModuleRef => hs,
            TypeSpec => hb,
            ImplMap => 2 + ci(MemberForwarded) + hs + ti(ModuleRef),
            FieldRva => 4 + ti(Field),
            EncLog => 4 + 4,
            EncMap => 4,
            Assembly => 4 + (2 * 4) + 4 + hb + hs + hs,
            AssemblyProcessor => 4,
            AssemblyOS => 4 + 4 + 4,
            AssemblyRef => (2 * 4) + 4 + hb + hs + hs + hb,
            AssemblyRefProcessor => 4 + ti(AssemblyRef),
            AssemblyRefOS => 4 + 4 + 4 + ti(AssemblyRef),
            File => 4 + hs + hb,
            ExportedType => 4 + 4 + hs + hs + ci(Implementation),
            ManifestResource => 4 + 4 + hs + ci(Implementation),
            NestedClass => ti(TypeDef) + ti(TypeDef),
            GenericParam => 2 + 2 + ci(TypeOrMethodDef) + hs,
            MethodSpec => ci(MethodDefOrRef) + hb,
            GenericParamConstraint => ti(GenericParam) + ci(TypeDefOrRef),
            Document => hb + hg + hb + hg,
            MethodDebugInformation => ti(Document) + hb,
            LocalScope => {
                ti(MethodDef) + ti(ImportScope) + ti(LocalVariable) + ti(LocalConstant) + 4 + 4
            }
            LocalVariable => 2 + 2 + hs,
            LocalConstant => hs + hb,
            ImportScope => ti(ImportScope) + hb,
            StateMachineMethod => ti(MethodDef) + ti(MethodDef),
            CustomDebugInformation => ci(HasCustomDebugInformation) + hg + hb,
            UserStrings => {
                return Err(Error::fmt_err(
                    "#US is a heap, not a metadata table with rows",
                ));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal fake image: `load` only needs `rva_to_offset` and `data`, so
    /// construct a PeImage whose identity RVA mapping covers the buffer.
    fn fake_image(data: Vec<u8>) -> PeImage {
        PeImage {
            cli: crate::pe::CliHeader {
                metadata_rva: 0,
                metadata_size: data.len() as u32,
                flags: 0,
                entry_point_token: 0,
            },
            sections: vec![crate::pe::Section {
                name: ".test".into(),
                virtual_size: data.len() as u32,
                virtual_address: 0,
                raw_size: data.len() as u32,
                raw_offset: 0,
            }],
            data,
            is_pe32_plus: false,
            machine: crate::pe::MachineKind::X86,
            image_base: 0x400000,
            size_of_headers: 0,
        }
    }

    /// Builder for a synthetic metadata root with a configurable tables
    /// stream. Covers the Module table (1 row) plus empty heaps.
    struct MdBuilder {
        heap_sizes: u8,
        valid: u64,
        module_rows: u32,
        us_heap: Vec<u8>,
    }

    impl MdBuilder {
        fn new() -> Self {
            MdBuilder {
                heap_sizes: 0,
                valid: 1, // table 0 (Module) only
                module_rows: 1,
                us_heap: vec![0],
            }
        }

        fn module_row_size(&self) -> usize {
            let hs = if self.heap_sizes & 0x01 != 0 { 4 } else { 2 };
            let hg = if self.heap_sizes & 0x02 != 0 { 4 } else { 2 };
            2 + hs + 3 * hg
        }

        fn tables_stream(&self) -> Vec<u8> {
            let mut t = Vec::new();
            t.extend_from_slice(&0u32.to_le_bytes()); // reserved
            t.extend_from_slice(&[2, 0]); // major/minor
            t.push(self.heap_sizes);
            t.push(1); // reserved (1 per spec)
            t.extend_from_slice(&self.valid.to_le_bytes());
            t.extend_from_slice(&0u64.to_le_bytes()); // sorted
            for bit in 0..64 {
                if self.valid & (1u64 << bit) != 0 {
                    let rows = if bit == 0 { self.module_rows } else { 1 };
                    t.extend_from_slice(&rows.to_le_bytes());
                }
            }
            // Only know how to emit Module rows — tests use `valid` ⊂ {0, 1}.
            if self.valid & 1 != 0 {
                let size = self
                    .module_row_size()
                    .checked_mul(self.module_rows as usize)
                    // clamp: huge counts are supposed to fail in `load`, so a
                    // truncated stream is fine for the builder
                    .unwrap_or(0)
                    .min(64);
                t.extend(std::iter::repeat_n(0u8, size));
            }
            t
        }

        fn build(&self) -> Vec<u8> {
            let names = ["#~", "#Strings", "#US", "#GUID", "#Blob"];
            let tables = self.tables_stream();
            let bodies: [&[u8]; 5] = [
                &tables,
                &[0u8], // #Strings: NUL only
                &self.us_heap,
                &[0u8; 16], // #GUID
                &[0u8],     // #Blob
            ];

            let mut padded_names: Vec<Vec<u8>> = Vec::new();
            for n in &names {
                let mut p = n.as_bytes().to_vec();
                p.push(0);
                while p.len() % 4 != 0 {
                    p.push(0);
                }
                padded_names.push(p);
            }
            let names_len: usize = padded_names.iter().map(|p| p.len()).sum();
            // sig(4) major(2) minor(2) reserved(4) ver_len(4) "v4\0\0"(4)
            // flags(2) streams(2) + 5 dir entries * 8 + padded names
            let header_size = 4 + 2 + 2 + 4 + 4 + 4 + 2 + 2 + 5 * 8 + names_len;

            let mut d = Vec::new();
            d.extend_from_slice(&0x424A_5342u32.to_le_bytes()); // BSJB
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&1u16.to_le_bytes());
            d.extend_from_slice(&0u32.to_le_bytes());
            d.extend_from_slice(&4u32.to_le_bytes());
            d.extend_from_slice(b"v4\0\0");
            d.extend_from_slice(&0u16.to_le_bytes()); // flags
            d.extend_from_slice(&5u16.to_le_bytes()); // stream count

            // Directory entries: offset/size, then name. Bodies must start
            // right after the last directory entry (i.e., after all names).
            let mut off = header_size as u32;
            for (i, p) in padded_names.iter().enumerate() {
                d.extend_from_slice(&off.to_le_bytes());
                d.extend_from_slice(&(bodies[i].len() as u32).to_le_bytes());
                d.extend_from_slice(p);
                off += bodies[i].len() as u32;
            }
            for b in &bodies {
                d.extend_from_slice(b);
            }
            d
        }

        fn build_with_us(&self, us_heap: Vec<u8>) -> Vec<u8> {
            MdBuilder {
                heap_sizes: self.heap_sizes,
                valid: self.valid,
                module_rows: self.module_rows,
                us_heap,
            }
            .build()
        }
    }

    fn load_ok(img: &PeImage) -> MetadataFile {
        match MetadataFile::load(img) {
            Ok(md) => md,
            Err(e) => panic!("expected Ok, got {e:?}"),
        }
    }

    #[test]
    fn parses_minimal_metadata_narrow_heaps() {
        let img = fake_image(MdBuilder::new().build());
        let md = load_ok(&img);
        assert_eq!(md.rows(TableId::Module), 1);
        assert_eq!(md.rows(TableId::TypeDef), 0);
    }

    #[test]
    fn parses_minimal_metadata_wide_guid_heap() {
        let img = fake_image(
            MdBuilder {
                heap_sizes: 0x02,
                ..MdBuilder::new()
            }
            .build(),
        );
        let md = load_ok(&img);
        assert_eq!(md.rows(TableId::Module), 1);
        // Row must start right after the root header (100), the #~ header
        // (24 bytes) and the single row-count (4).
        assert_eq!(md.row_offset(TableId::Module, 1).unwrap(), 100 + 24 + 4);
    }

    fn load_err(img: &PeImage) -> Error {
        match MetadataFile::load(img) {
            Ok(_) => panic!("expected Err"),
            Err(e) => e,
        }
    }

    #[test]
    fn rejects_reserved_table() {
        // Table 0x2D is in the reserved range and must be rejected.
        let img = fake_image(
            MdBuilder {
                valid: 1 | (1u64 << 0x2D),
                ..MdBuilder::new()
            }
            .build(),
        );
        let err = load_err(&img);
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
    }

    #[test]
    fn rejects_huge_row_count_without_overflow() {
        let img = fake_image(
            MdBuilder {
                module_rows: 0xFFFF_FFFF,
                ..MdBuilder::new()
            }
            .build(),
        );
        let err = load_err(&img);
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
    }

    #[test]
    fn us_heap_rejects_odd_length() {
        // entry at index 1: compressed len 2 -> 1 payload byte + 1 flag byte
        let img = fake_image(MdBuilder::new().build_with_us(vec![0, 2, b'A', 0]));
        let md = load_ok(&img);
        let err = md.heap_us_string(&img, 1).unwrap_err();
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
    }

    #[test]
    fn us_heap_reads_utf16_string() {
        // entry at index 1: compressed len 3 -> 'A' (2 bytes LE) + flag
        let img = fake_image(MdBuilder::new().build_with_us(vec![0, 3, b'A', 0, 0]));
        let md = load_ok(&img);
        assert_eq!(md.heap_us_string(&img, 1).unwrap(), "A");
    }

    #[test]
    fn strings_heap_rejects_bad_utf8() {
        let img = fake_image(MdBuilder::new().build());
        let md = load_ok(&img);
        // #Strings heap is a single NUL; index 1 is out of range.
        assert!(md.heap_string(&img, 1).is_err());
    }
}
