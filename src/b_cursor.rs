//! Little-endian byte cursor over a byte slice with boundary-checked reads.

use crate::error::{Error, Result};

#[derive(Clone)]
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8], pos: usize) -> Cursor<'a> {
        Cursor { data, pos }
    }

    pub fn from_slice(data: &'a [u8]) -> Cursor<'a> {
        Cursor { data, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn seek(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn need(&self, n: usize) -> Result<()> {
        if self.remaining() < n {
            Err(Error::fmt_err(format!(
                "unexpected end of data at 0x{:X} (need {n} bytes, have {})",
                self.pos,
                self.remaining()
            )))
        } else {
            Ok(())
        }
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        self.need(1)?;
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        self.need(2)?;
        let v = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        self.need(4)?;
        let v = u32::from_le_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        self.need(8)?;
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_le_bytes(b))
    }

    pub fn read_i32(&mut self) -> Result<i32> {
        Ok(self.read_u32()? as i32)
    }

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.need(n)?;
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn read_slice_at(&self, offset: usize, n: usize) -> Result<&'a [u8]> {
        if offset
            .checked_add(n)
            .is_none_or(|end| end > self.data.len())
        {
            return Err(Error::fmt_err(format!(
                "slice out of range: offset 0x{offset:X}, len {n}, total 0x{:X}",
                self.data.len()
            )));
        }
        Ok(&self.data[offset..offset + n])
    }

    /// ECMA-335 II.23.2 compressed unsigned integer.
    pub fn read_compressed_u32(&mut self) -> Result<u32> {
        Ok(self.read_compressed_u32_w()?.0)
    }

    /// Compressed unsigned integer together with the encoding width in bytes.
    /// The width is required by `read_compressed_i32` for correct sign
    /// extension: the same raw value sign-extends differently depending on
    /// how many bytes it was encoded in.
    pub fn read_compressed_u32_w(&mut self) -> Result<(u32, usize)> {
        let b0 = self.read_u8()?;
        if b0 & 0x80 == 0 {
            Ok((b0 as u32, 1))
        } else if b0 & 0xC0 == 0x80 {
            let b1 = self.read_u8()?;
            Ok(((((b0 & 0x3F) as u32) << 8) | b1 as u32, 2))
        } else if b0 & 0xE0 == 0xC0 {
            let b1 = self.read_u8()?;
            let b2 = self.read_u8()?;
            let b3 = self.read_u8()?;
            Ok((
                (((b0 & 0x1F) as u32) << 24) | ((b1 as u32) << 16) | ((b2 as u32) << 8) | b3 as u32,
                4,
            ))
        } else {
            Err(Error::fmt_err("invalid compressed integer"))
        }
    }

    /// Width in bytes a compressed integer occupied, given the leading byte.
    #[cfg(test)]
    fn compressed_width(b0: u8) -> usize {
        if b0 & 0x80 == 0 {
            1
        } else if b0 & 0xC0 == 0x80 {
            2
        } else {
            4
        }
    }

    /// ECMA-335 II.23.2 compressed signed integer (28-bit range).
    /// Encoded as a compressed unsigned integer whose bit 0 holds the sign
    /// and the remaining bits the absolute value: decode, then un-rotate.
    pub fn read_compressed_i32(&mut self) -> Result<i32> {
        let (raw, _width) = self.read_compressed_u32_w()?;
        let magnitude = (raw >> 1) as i32;
        Ok(if raw & 1 == 1 { -magnitude } else { magnitude })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cu32(bytes: &[u8]) -> u32 {
        let (v, w) = Cursor::from_slice(bytes).read_compressed_u32_w().unwrap();
        assert_eq!(w, super::Cursor::compressed_width(bytes[0]));
        v
    }

    fn ci32(bytes: &[u8]) -> i32 {
        Cursor::from_slice(bytes).read_compressed_i32().unwrap()
    }

    // Compressed unsigned: boundary vectors from ECMA-335 II.23.2.
    #[test]
    fn compressed_u32_boundaries() {
        assert_eq!(cu32(&[0x03]), 3);
        assert_eq!(cu32(&[0x7F]), 0x7F);
        assert_eq!(cu32(&[0x80, 0x80]), 0x80);
        assert_eq!(cu32(&[0xBF, 0xFF]), 0x3FFF);
        assert_eq!(cu32(&[0xC0, 0x00, 0x40, 0x00]), 0x4000);
        assert_eq!(cu32(&[0xDF, 0xFF, 0xFF, 0xFF]), 0x1FFF_FFFF);
        assert!(
            Cursor::from_slice(&[0xE0, 0, 0, 0])
                .read_compressed_u32()
                .is_err()
        );
        assert!(Cursor::from_slice(&[0x80]).read_compressed_u32().is_err());
    }

    // Compressed signed: examples straight from the spec table (ECMA-335
    // II.23.2): bytes -> value.
    #[test]
    fn compressed_i32_spec_vectors() {
        assert_eq!(ci32(&[0x06]), 3);
        assert_eq!(ci32(&[0x07]), -3);
        assert_eq!(ci32(&[0x03]), -1);
        assert_eq!(ci32(&[0x00]), 0);
        assert_eq!(ci32(&[0x80, 0x80]), 64);
        assert_eq!(ci32(&[0xC0, 0x00, 0x40, 0x01]), -8192);
        assert_eq!(ci32(&[0xC0, 0x00, 0x40, 0x00]), 8192);
        assert_eq!(ci32(&[0xDF, 0xFF, 0xFF, 0xFE]), 0x0FFF_FFFF);
        // Most negative value: 28-bit magnitude, 4-byte form.
        assert_eq!(ci32(&[0xDF, 0xFF, 0xFF, 0xFF]), -0x0FFF_FFFF);
        // 0xE0 prefix is not a valid compressed integer.
        assert!(
            Cursor::from_slice(&[0xE0, 0, 0, 0])
                .read_compressed_i32()
                .is_err()
        );
    }

    // Round-trip against a reference encoder for the full 28-bit range edges.
    #[test]
    fn compressed_i32_roundtrip() {
        fn enc(v: i32) -> Vec<u8> {
            let raw = if v < 0 {
                (((-(v as i64)) as u32) << 1) | 1
            } else {
                (v as u32) << 1
            };
            if raw <= 0x7F {
                vec![raw as u8]
            } else if raw <= 0x3FFF {
                vec![0x80 | (raw >> 8) as u8, raw as u8]
            } else {
                vec![
                    0xC0 | (raw >> 24) as u8,
                    (raw >> 16) as u8,
                    (raw >> 8) as u8,
                    raw as u8,
                ]
            }
        }
        for v in [
            0,
            1,
            -1,
            63,
            -64,
            64,
            -65,
            8191,
            -8192,
            8192,
            -8193,
            0x0FFF_FFFF,
            -0x0FFF_FFFF,
            123_456,
            -123_456,
        ] {
            assert_eq!(ci32(&enc(v)), v, "roundtrip {v}");
        }
    }
}
