//! Minimal, bounds-checked PE parsing for data the `object` API does not expose:
//! IAT slot addresses and the MSVC Rich header.

/// An imported symbol together with the IAT slot used by indirect calls.
#[derive(Debug, Clone)]
pub struct PeImport {
    /// Imported symbol name.
    pub name: String,
    /// Importing library.
    pub library: String,
    /// Virtual address of the IAT entry.
    pub slot: u64,
}

/// One decoded Rich header record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RichEntry {
    /// Microsoft product id.
    pub product_id: u16,
    /// Toolchain build number.
    pub build: u16,
    /// Number of objects produced with this tool.
    pub count: u32,
}

/// Decoded MSVC Rich header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichHeader {
    /// XOR key used by the header.
    pub key: u32,
    /// Decoded records.
    pub entries: Vec<RichEntry>,
}

impl RichHeader {
    /// The highest toolchain build number in the header.
    #[must_use]
    pub fn max_build(&self) -> Option<u16> {
        self.entries.iter().map(|entry| entry.build).max()
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn read_c_string(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let end = tail.iter().position(|&b| b == 0)?;
    if end == 0 || end > 512 {
        return None;
    }
    let text = &tail[..end];
    if !text.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    String::from_utf8(text.to_vec()).ok()
}

struct PeHeaders {
    optional_header: usize,
    optional_magic: u16,
    number_of_sections: u16,
    sections_offset: usize,
}

fn parse_headers(data: &[u8]) -> Option<PeHeaders> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let e_lfanew = usize::try_from(read_u32(data, 0x3c)?).ok()?;
    if data.get(e_lfanew..e_lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew.checked_add(4)?;
    let number_of_sections = read_u16(data, coff.checked_add(2)?)?;
    let size_of_optional_header = read_u16(data, coff.checked_add(16)?)?;
    let optional_header = coff.checked_add(20)?;
    let optional_magic = read_u16(data, optional_header)?;
    if optional_magic != 0x10b && optional_magic != 0x20b {
        return None;
    }
    let sections_offset = optional_header.checked_add(usize::from(size_of_optional_header))?;
    Some(PeHeaders {
        optional_header,
        optional_magic,
        number_of_sections,
        sections_offset,
    })
}

impl PeHeaders {
    fn data_directory(&self, data: &[u8], index: usize) -> Option<(u32, u32)> {
        let (dirs_offset, count_offset) = if self.optional_magic == 0x20b {
            (112usize, 108usize)
        } else {
            (96usize, 92usize)
        };
        let count = read_u32(data, self.optional_header.checked_add(count_offset)?)?;
        if u32::try_from(index).ok()? >= count {
            return None;
        }
        let offset = self
            .optional_header
            .checked_add(dirs_offset)?
            .checked_add(index.checked_mul(8)?)?;
        let rva = read_u32(data, offset)?;
        let size = read_u32(data, offset.checked_add(4)?)?;
        if rva == 0 {
            None
        } else {
            Some((rva, size))
        }
    }

    fn rva_to_offset(&self, data: &[u8], rva: u32, needed: usize) -> Option<usize> {
        for index in 0..self.number_of_sections {
            let header = self
                .sections_offset
                .checked_add(usize::from(index).checked_mul(40)?)?;
            let virtual_address = read_u32(data, header.checked_add(12)?)?;
            let raw_size = read_u32(data, header.checked_add(16)?)?;
            let raw_pointer = read_u32(data, header.checked_add(20)?)?;
            // Only bytes backed by the section's raw data are mapped; the
            // virtual-only tail (virtual_size > raw_size) has no file bytes.
            let start = u64::from(virtual_address);
            let span = u64::from(raw_size);
            let rva64 = u64::from(rva);
            if rva64 >= start && rva64 < start.saturating_add(span) {
                let delta = rva64 - start;
                let needed64 = u64::try_from(needed.max(1)).ok()?;
                if delta.checked_add(needed64)? > span {
                    return None;
                }
                let offset = usize::try_from(raw_pointer)
                    .ok()?
                    .checked_add(usize::try_from(delta).ok()?)?;
                if offset.checked_add(needed.max(1))? <= data.len() {
                    return Some(offset);
                }
                return None;
            }
        }
        None
    }

}

/// Parse the import directory and return every imported name with its IAT slot.
#[must_use]
pub fn parse_imports(data: &[u8], image_base: u64, is_64: bool) -> Vec<PeImport> {
    let Some(headers) = parse_headers(data) else {
        return Vec::new();
    };
    let Some((import_rva, _)) = headers.data_directory(data, 1) else {
        return Vec::new();
    };
    let Some(mut descriptor) = headers.rva_to_offset(data, import_rva, 20) else {
        return Vec::new();
    };
    let thunk_size = if is_64 { 8usize } else { 4usize };
    let mut imports = Vec::new();
    let mut guard = 0usize;

    while guard < 4096 {
        guard += 1;
        let original_thunk = read_u32(data, descriptor);
        let name_rva = read_u32(data, descriptor.saturating_add(12));
        let first_thunk = read_u32(data, descriptor.saturating_add(16));
        let (Some(original_thunk), Some(name_rva), Some(first_thunk)) =
            (original_thunk, name_rva, first_thunk)
        else {
            break;
        };
        if original_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let library = headers
            .rva_to_offset(data, name_rva, 1)
            .and_then(|offset| read_c_string(data, offset))
            .unwrap_or_default();
        let thunk_rva = if original_thunk != 0 {
            original_thunk
        } else {
            first_thunk
        };
        if let Some(mut thunk_offset) = headers.rva_to_offset(data, thunk_rva, thunk_size) {
            for index in 0..65536usize {
                let value = if is_64 {
                    read_u64(data, thunk_offset)
                } else {
                    read_u32(data, thunk_offset).map(u64::from)
                };
                let Some(value) = value else { break };
                if value == 0 {
                    break;
                }
                let ordinal = if is_64 {
                    value & (1 << 63) != 0
                } else {
                    value & (1 << 31) != 0
                };
                let name = if ordinal {
                    format!("ordinal_{}", value & 0xffff)
                } else {
                    let Some(hint_name_offset) = headers.rva_to_offset(data, value as u32, 2) else {
                        break;
                    };
                    match read_c_string(data, hint_name_offset.saturating_add(2)) {
                        Some(name) => name,
                        None => break,
                    }
                };
                let slot_delta = u64::try_from(index)
                    .ok()
                    .and_then(|i| i.checked_mul(thunk_size as u64));
                let Some(slot_delta) = slot_delta else { break };
                imports.push(PeImport {
                    name,
                    library: library.clone(),
                    slot: image_base
                        .saturating_add(u64::from(first_thunk))
                        .saturating_add(slot_delta),
                });
                thunk_offset = match thunk_offset.checked_add(thunk_size) {
                    Some(offset) => offset,
                    None => break,
                };
            }
        }
        descriptor = match descriptor.checked_add(20) {
            Some(offset) => offset,
            None => break,
        };
    }

    imports
}

/// Decode the MSVC Rich header, if present.
#[must_use]
pub fn parse_rich_header(data: &[u8]) -> Option<RichHeader> {
    let e_lfanew = usize::try_from(read_u32(data, 0x3c)?).ok()?;
    let limit = e_lfanew.min(data.len()).max(0x40);
    if limit <= 0x48 {
        return None;
    }
    let mut rich_offset = None;
    for offset in 0x40..limit.saturating_sub(8) {
        if data.get(offset..offset + 4) == Some(b"Rich") {
            rich_offset = Some(offset);
        }
    }
    let rich_offset = rich_offset?;
    let key = read_u32(data, rich_offset.checked_add(4)?)?;
    let dans = u32::from_le_bytes(*b"DanS") ^ key;

    let mut start = None;
    for offset in 0x40..rich_offset {
        if read_u32(data, offset) == Some(dans) {
            start = Some(offset);
        }
    }
    let start = start?;
    let mut entries = Vec::new();
    let mut offset = start.checked_add(16)?;
    while offset.checked_add(8)? <= rich_offset {
        let comp_id = read_u32(data, offset)? ^ key;
        let count = read_u32(data, offset.checked_add(4)?)? ^ key;
        let product_id = (comp_id >> 16) as u16;
        let build = comp_id as u16;
        if comp_id != 0 || count != 0 {
            entries.push(RichEntry {
                product_id,
                build,
                count,
            });
        }
        offset += 8;
    }
    if entries.is_empty() {
        None
    } else {
        Some(RichHeader { key, entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe_data() {
        assert!(parse_imports(b"not a pe", 0, true).is_empty());
        assert!(parse_rich_header(b"MZ but no pe header").is_none());
    }

    #[test]
    fn decodes_synthetic_rich_header() {
        let key = 0x1234_5678u32;
        let mut data = vec![0u8; 0x100];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let dans = u32::from_le_bytes(*b"DanS") ^ key;
        data[0x40..0x44].copy_from_slice(&dans.to_le_bytes());
        data[0x44..0x48].copy_from_slice(&0u32.to_le_bytes());
        data[0x48..0x4c].copy_from_slice(&0u32.to_le_bytes());
        data[0x4c..0x50].copy_from_slice(&0u32.to_le_bytes());
        let comp = (0x00e0u32 << 16) | 33130;
        data[0x50..0x54].copy_from_slice(&(comp ^ key).to_le_bytes());
        data[0x54..0x58].copy_from_slice(&(7u32 ^ key).to_le_bytes());
        data[0x58..0x5c].copy_from_slice(b"Rich");
        data[0x5c..0x60].copy_from_slice(&key.to_le_bytes());

        let rich = parse_rich_header(&data).unwrap();
        assert_eq!(rich.key, key);
        assert_eq!(rich.max_build(), Some(33130));
        assert_eq!(rich.entries[0].product_id, 0x00e0);
    }
}
