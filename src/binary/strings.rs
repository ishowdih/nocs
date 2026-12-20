//! Printable string extraction (ASCII/UTF-8 and UTF-16LE).

use super::{SectionInfo, StringRef};

/// Encoding of a recovered string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StringEncoding {
    /// ASCII or UTF-8 bytes.
    Ascii,
    /// Little-endian UTF-16.
    Utf16Le,
}

impl StringEncoding {
    /// Short label for diagnostics.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
        }
    }
}

const MIN_ASCII_LEN: usize = 4;
const MIN_UTF16_CHARS: usize = 4;
const MAX_STRINGS: usize = 500_000;

fn printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

fn address_for_offset(sections: &[SectionInfo], offset: u64) -> u64 {
    for section in sections {
        let Some(file_offset) = section.file_offset else {
            continue;
        };
        let Some(end) = file_offset.checked_add(section.data.len() as u64) else {
            continue;
        };
        if offset >= file_offset && offset < end {
            return section.address.saturating_add(offset - file_offset);
        }
    }
    0
}

/// Extract printable strings from the whole file.
///
/// Scanning the whole file (not only mapped sections) is intentional: frozen
/// Python applications keep their archive in a PE overlay outside sections.
#[must_use]
pub fn scan(raw: &[u8], sections: &[SectionInfo]) -> Vec<StringRef> {
    let mut out = Vec::new();
    scan_ascii(raw, sections, &mut out);
    if out.len() < MAX_STRINGS {
        scan_utf16le(raw, sections, &mut out);
    }
    out
}

fn scan_ascii(raw: &[u8], sections: &[SectionInfo], out: &mut Vec<StringRef>) {
    let mut index = 0usize;
    while index < raw.len() && out.len() < MAX_STRINGS {
        if !printable(raw[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < raw.len() && printable(raw[index]) {
            index += 1;
        }
        let bytes = &raw[start..index];
        if bytes.len() < MIN_ASCII_LEN || bytes.iter().all(|&b| b == b' ') {
            continue;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        out.push(StringRef {
            address: address_for_offset(sections, start as u64),
            file_offset: start as u64,
            text: text.to_owned(),
            encoding: StringEncoding::Ascii,
        });
    }
}

fn scan_utf16le(raw: &[u8], sections: &[SectionInfo], out: &mut Vec<StringRef>) {
    let mut index = 0usize;
    while index + 1 < raw.len() && out.len() < MAX_STRINGS {
        if !(printable(raw[index]) && raw[index + 1] == 0) {
            index += 1;
            continue;
        }
        let start = index;
        let mut text = String::new();
        while index + 1 < raw.len() && printable(raw[index]) && raw[index + 1] == 0 {
            text.push(char::from(raw[index]));
            index += 2;
        }
        if text.chars().count() < MIN_UTF16_CHARS {
            continue;
        }
        out.push(StringRef {
            address: address_for_offset(sections, start as u64),
            file_offset: start as u64,
            text,
            encoding: StringEncoding::Utf16Le,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(address: u64, file_offset: u64, data: &[u8]) -> SectionInfo {
        SectionInfo {
            name: ".rdata".to_owned(),
            address,
            size: data.len() as u64,
            file_offset: Some(file_offset),
            data: data.to_vec(),
            executable: false,
            writable: false,
        }
    }

    #[test]
    fn finds_ascii_and_maps_addresses() {
        let data = b"\0\0Hello, world!\0";
        let sections = vec![section(0x1000, 0, data)];
        let strings = scan(data, &sections);
        assert_eq!(strings.len(), 1);
        assert_eq!(strings[0].text, "Hello, world!");
        assert_eq!(strings[0].address, 0x1002);
    }

    #[test]
    fn finds_utf16_strings() {
        let mut data = Vec::new();
        for unit in "wide string".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        let strings = scan(&data, &[]);
        assert!(strings
            .iter()
            .any(|s| s.text == "wide string" && s.encoding == StringEncoding::Utf16Le));
    }

    #[test]
    fn ignores_short_runs() {
        let strings = scan(b"ab\0cd\0", &[]);
        assert!(strings.is_empty());
    }
}
