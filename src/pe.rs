//! PE/COFF image loading: sections, data directories, RVA translation.

use crate::b_cursor::Cursor;
use crate::error::{Error, Result};

pub const DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
}

#[derive(Debug, Clone)]
pub struct CliHeader {
    /// RVA of the metadata root.
    pub metadata_rva: u32,
    pub metadata_size: u32,
    pub flags: u32,
    pub entry_point_token: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineKind {
    X86,
    X64,
    Other,
}

pub struct PeImage {
    pub data: Vec<u8>,
    pub sections: Vec<Section>,
    pub cli: CliHeader,
    pub is_pe32_plus: bool,
    pub machine: MachineKind,
    /// Preferred image base (for diagnostics only; we are not relocating).
    pub image_base: u64,
    /// `SizeOfHeaders` from the optional header: RVAs below this map 1:1 to
    /// file offsets (PE spec §3.4.2).
    pub size_of_headers: u32,
}

impl PeImage {
    pub fn load(data: Vec<u8>) -> Result<PeImage> {
        let mut c = Cursor::from_slice(&data);

        // DOS header: 'MZ', e_lfanew at 0x3C
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return Err(Error::fmt_err("missing MZ signature"));
        }
        c.seek(0x3C);
        let pe_offset = c.read_u32()? as usize;
        if pe_offset < 0x40 {
            return Err(Error::fmt_err("PE header overlaps DOS header"));
        }

        let mut c = Cursor::new(&data, pe_offset);
        let sig = c.read_u32()?;
        if sig != 0x0000_4550 {
            // 'PE\0\0'
            return Err(Error::fmt_err("missing PE signature"));
        }

        // COFF header
        let machine = c.read_u16()?;
        let machine_kind = match machine {
            0x014c => MachineKind::X86,
            0x8664 => MachineKind::X64,
            _ => MachineKind::Other,
        };
        let num_sections = c.read_u16()? as usize;
        let _timestamp = c.read_u32()?;
        let _sym_ptr = c.read_u32()?;
        let _sym_count = c.read_u32()?;
        let opt_header_size = c.read_u16()? as usize;
        let _characteristics = c.read_u16()?;

        // Optional header
        let opt_start = c.pos();
        let magic = c.read_u16()?;
        if opt_header_size < 2 {
            return Err(Error::fmt_err("optional header is too small"));
        }
        let opt_end = opt_start
            .checked_add(opt_header_size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| Error::fmt_err("optional header out of range"))?;
        let (is_pe32_plus, num_dirs, image_base) = match magic {
            0x10B => {
                c.seek(opt_start + 28);
                let base = c.read_u32()? as u64;
                c.seek(opt_start + 92);
                let n = c.read_u32()? as usize;
                (false, n, base)
            }
            0x20B => {
                c.seek(opt_start + 24);
                let base = c.read_u64()?;
                c.seek(opt_start + 108);
                let n = c.read_u32()? as usize;
                (true, n, base)
            }
            m => {
                return Err(Error::fmt_err(format!(
                    "bad optional header magic 0x{m:04X}"
                )));
            }
        };

        // Data directories start after the fixed optional header part.
        let dirs_offset = opt_start
            .checked_add(if is_pe32_plus { 112 } else { 96 })
            .ok_or_else(|| Error::fmt_err("data directory offset overflows"))?;
        if dirs_offset > opt_end {
            return Err(Error::fmt_err(
                "optional header is too small for data directories",
            ));
        }
        c.seek(dirs_offset);
        let mut dirs: Vec<(u32, u32)> = Vec::new(); // (rva, size)
        for _ in 0..num_dirs.max(DIRECTORY_ENTRY_COM_DESCRIPTOR + 1) {
            if c.pos().checked_add(8).is_none_or(|end| end > opt_end) {
                break;
            }
            let rva = c.read_u32()?;
            let size = c.read_u32()?;
            dirs.push((rva, size));
        }

        let (cli_rva, _cli_size) = dirs
            .get(DIRECTORY_ENTRY_COM_DESCRIPTOR)
            .copied()
            .unwrap_or((0, 0));
        if cli_rva == 0 {
            return Err(Error::fmt_err(
                "image has no CLI header (not a .NET assembly?)",
            ));
        }

        // PE spec: RVAs below SizeOfHeaders map 1:1 onto file offsets.
        // SizeOfHeaders sits at opt_start + 60 in both PE32 and PE32+.
        let size_of_headers = {
            let mut hc = Cursor::new(&data, opt_start + 60);
            hc.read_u32()?
        };

        // Sections
        let sections_offset = opt_end;
        let sections_end = opt_end
            .checked_add(
                num_sections
                    .checked_mul(40)
                    .ok_or_else(|| Error::fmt_err("section table size overflows address space"))?,
            )
            .filter(|&end| end <= data.len())
            .ok_or_else(|| Error::fmt_err("section table out of range"))?;
        let mut sections = Vec::with_capacity(num_sections);
        for section_offset in (sections_offset..sections_end).step_by(40) {
            let mut sc = Cursor::new(&data, section_offset);
            let name_bytes = sc.read_bytes(8)?;
            let name = name_bytes
                .iter()
                .take_while(|&&b| b != 0)
                .map(|&b| b as char)
                .collect::<String>();
            let virtual_size = sc.read_u32()?;
            let virtual_address = sc.read_u32()?;
            let raw_size = sc.read_u32()?;
            let raw_offset = sc.read_u32()?;
            sections.push(Section {
                name,
                virtual_size,
                virtual_address,
                raw_size,
                raw_offset,
            });
        }

        // Reject ambiguous section maps before RVA lookup. PE section order is
        // ascending by RVA and raw ranges must not overlap.
        let mut previous_rva_end = 0u32;
        let mut raw_ranges = Vec::with_capacity(num_sections);
        for section in &sections {
            let rva_span = section.virtual_size.max(section.raw_size);
            let rva_end = section
                .virtual_address
                .checked_add(rva_span)
                .ok_or_else(|| Error::fmt_err("section RVA range overflows"))?;
            if section.virtual_address < previous_rva_end {
                return Err(Error::fmt_err("sections overlap or are out of RVA order"));
            }
            previous_rva_end = rva_end;
            let raw_end = (section.raw_offset as usize)
                .checked_add(section.raw_size as usize)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| Error::fmt_err("section raw data out of range"))?;
            if section.raw_size > 0 {
                raw_ranges.push((section.raw_offset as usize, raw_end));
            }
        }
        raw_ranges.sort_unstable();
        if raw_ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(Error::fmt_err("section raw data ranges overlap"));
        }

        // CLI header
        let mut img = PeImage {
            cli: CliHeader {
                metadata_rva: 0,
                metadata_size: 0,
                flags: 0,
                entry_point_token: 0,
            },
            data,
            sections,
            is_pe32_plus,
            machine: machine_kind,
            image_base,
            size_of_headers,
        };

        let cli_off = img
            .rva_to_offset(cli_rva)
            .ok_or_else(|| Error::fmt_err("CLI header RVA not inside any section"))?;
        let mut cc = Cursor::new(&img.data, cli_off);
        let _cb = cc.read_u32()?; // size of header
        let _major_rt = cc.read_u16()?;
        let _minor_rt = cc.read_u16()?;
        let metadata_rva = cc.read_u32()?;
        let metadata_size = cc.read_u32()?;
        let flags = cc.read_u32()?;
        let entry_point_token = cc.read_u32()?;
        img.cli = CliHeader {
            metadata_rva,
            metadata_size,
            flags,
            entry_point_token,
        };

        Ok(img)
    }

    /// Translate RVA to a file offset.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            // Per PE spec, virtual size may be smaller than the raw/mapped size.
            let span = s.virtual_size.max(s.raw_size);
            let section_end = s.virtual_address.checked_add(span)?;
            if rva >= s.virtual_address && rva < section_end {
                let within = (rva - s.virtual_address) as usize;
                if within < s.raw_size as usize {
                    return Some(s.raw_offset as usize + within);
                }
                // Zero-filled tail (e.g. .bss-like data) — return offset into raw as
                // far as it goes; callers reading metadata never hit this.
                return None;
            }
        }
        // PE spec: an RVA below SizeOfHeaders is the same as the file offset.
        if rva < self.size_of_headers && (rva as usize) < self.data.len() {
            return Some(rva as usize);
        }
        None
    }

    /// Read `len` bytes at an RVA.
    pub fn read_at_rva(&self, rva: u32, len: usize) -> Result<&[u8]> {
        let off = self
            .rva_to_offset(rva)
            .ok_or_else(|| Error::fmt_err(format!("RVA 0x{rva:X} not mapped")))?;
        if off.checked_add(len).is_none_or(|e| e > self.data.len()) {
            return Err(Error::fmt_err("RVA read out of range"));
        }
        Ok(&self.data[off..off + len])
    }

    /// Read `len` bytes at a file offset (used for metadata, whose offsets are
    /// relative to the metadata root which itself lives at a file offset).
    pub fn read_at_offset(&self, offset: usize, len: usize) -> Result<&[u8]> {
        if offset.checked_add(len).is_none_or(|e| e > self.data.len()) {
            return Err(Error::fmt_err("file offset read out of range"));
        }
        Ok(&self.data[offset..offset + len])
    }
}
