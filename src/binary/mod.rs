//! Binary parsing and feature extraction.
//!
//! All parsing is implemented with safe Rust: `object` handles the container
//! formats, and small, bounds-checked readers handle the PE details that the
//! unified API does not expose (IAT slot addresses and the Rich header).

mod buildinfo;
mod pe;
mod strings;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget};

use crate::error::{Error, Result};

pub use buildinfo::{GoBuildInfo, PycInfo};
pub use pe::{RichEntry, RichHeader};
pub use strings::StringEncoding;

/// Container format of the analyzed binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    /// Executable and Linkable Format (Unix).
    Elf,
    /// Portable Executable (Windows).
    Pe,
    /// Mach-O (macOS).
    MachO,
    /// Bare COFF object file.
    Coff,
    /// CPython bytecode (`.pyc`).
    PythonBytecode,
}

impl BinaryFormat {
    /// Human-readable format name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::Pe => "PE",
            Self::MachO => "Mach-O",
            Self::Coff => "COFF",
            Self::PythonBytecode => "CPython bytecode",
        }
    }
}

/// CPU architecture of the analyzed binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
    /// 32-bit ARM.
    Arm,
    /// 64-bit ARM.
    Aarch64,
    /// 32-bit RISC-V.
    Riscv32,
    /// 64-bit RISC-V.
    Riscv64,
    /// Anything else.
    Other,
}

impl Architecture {
    /// Display name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
            Self::Arm => "ARM",
            Self::Aarch64 => "AArch64",
            Self::Riscv32 => "RISC-V 32",
            Self::Riscv64 => "RISC-V 64",
            Self::Other => "unknown architecture",
        }
    }

    /// Whether the architecture uses the x86 instruction encoding.
    #[must_use]
    pub fn is_x86(self) -> bool {
        matches!(self, Self::X86 | Self::X86_64)
    }
}

fn map_arch(arch: object::Architecture) -> Architecture {
    match arch {
        object::Architecture::I386 => Architecture::X86,
        object::Architecture::X86_64 | object::Architecture::X86_64_X32 => Architecture::X86_64,
        object::Architecture::Arm => Architecture::Arm,
        object::Architecture::Aarch64 | object::Architecture::Aarch64_Ilp32 => {
            Architecture::Aarch64
        }
        object::Architecture::Riscv32 => Architecture::Riscv32,
        object::Architecture::Riscv64 => Architecture::Riscv64,
        _ => Architecture::Other,
    }
}

/// One section of the binary.
#[derive(Debug, Clone)]
pub struct SectionInfo {
    /// Section name (may be empty for stripped section headers).
    pub name: String,
    /// Virtual address of the section.
    pub address: u64,
    /// Size in memory.
    pub size: u64,
    /// Offset of the section data in the file, if backed by file data.
    pub file_offset: Option<u64>,
    /// File-backed bytes of the section.
    pub data: Vec<u8>,
    /// Whether the section is executable.
    pub executable: bool,
    /// Whether the section is writable.
    pub writable: bool,
}

impl SectionInfo {
    /// End address (exclusive) of the section's mapped data.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.address
            .saturating_add(self.size.max(self.data.len() as u64))
    }

    /// Whether a virtual address falls inside this section.
    #[must_use]
    pub fn contains_address(&self, address: u64) -> bool {
        address >= self.address && address < self.end()
    }
}

/// A symbol from the static or dynamic symbol table.
#[derive(Debug, Clone)]
pub struct SymbolInfo {
    /// Symbol name.
    pub name: String,
    /// Virtual address.
    pub address: u64,
    /// Size in bytes, when known.
    pub size: u64,
    /// Whether this is a function symbol.
    pub is_function: bool,
    /// Whether the symbol has global binding.
    pub is_global: bool,
}

/// An imported function.
#[derive(Debug, Clone)]
pub struct ImportInfo {
    /// Imported symbol name.
    pub name: String,
    /// Library that provides the symbol (may be empty).
    pub library: String,
    /// Address of the IAT/GOT slot used by indirect calls, when known.
    pub slot: Option<u64>,
}

/// A printable string recovered from the file.
#[derive(Debug, Clone)]
pub struct StringRef {
    /// Virtual address of the string, or 0 when it lives outside mapped sections.
    pub address: u64,
    /// Offset in the file.
    pub file_offset: u64,
    /// Decoded text.
    pub text: String,
    /// Encoding of the original bytes.
    pub encoding: StringEncoding,
}

/// A fully parsed binary plus precomputed analysis features.
#[derive(Debug, Clone)]
pub struct BinaryImage {
    /// Input path.
    pub path: PathBuf,
    /// Container format.
    pub format: BinaryFormat,
    /// CPU architecture.
    pub arch: Architecture,
    /// 32 or 64.
    pub bits: u8,
    /// Whether the binary is little-endian.
    pub little_endian: bool,
    /// Entry point virtual address (0 when not applicable).
    pub entry_point: u64,
    /// Base address used by the loader.
    pub image_base: u64,
    /// Sections, in file order.
    pub sections: Vec<SectionInfo>,
    /// Symbols from static and dynamic tables.
    pub symbols: Vec<SymbolInfo>,
    /// Imported symbols.
    pub imports: Vec<ImportInfo>,
    /// Unique imported library names.
    pub libraries: Vec<String>,
    /// Printable strings.
    pub strings: Vec<StringRef>,
    /// Go build metadata, when present.
    pub go_buildinfo: Option<GoBuildInfo>,
    /// MSVC Rich header, when present.
    pub rich_header: Option<RichHeader>,
    /// CPython bytecode metadata, when the input is a `.pyc`.
    pub pyc_info: Option<PycInfo>,
    /// Non-fatal parsing notes.
    pub warnings: Vec<String>,
    /// Full file contents (used for metadata scans such as PyInstaller cookies).
    pub(crate) raw: Vec<u8>,
}

impl BinaryImage {
    /// Load and parse a binary from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let metadata = std::fs::metadata(path).map_err(|source| Error::ReadInput {
            path: path.to_path_buf(),
            source,
        })?;
        if !metadata.is_file() {
            return Err(Error::NotAFile(path.to_path_buf()));
        }
        let raw = std::fs::read(path).map_err(|source| Error::ReadInput {
            path: path.to_path_buf(),
            source,
        })?;
        if raw.is_empty() {
            return Err(Error::EmptyInput(path.to_path_buf()));
        }
        Self::from_bytes(path.to_path_buf(), raw)
    }

    /// Parse a binary already held in memory.
    pub fn from_bytes(path: PathBuf, raw: Vec<u8>) -> Result<Self> {
        let file = match object::File::parse(&*raw) {
            Ok(file) => file,
            Err(err) => {
                if let Some(pyc) = buildinfo::detect_pyc(&raw) {
                    let strings = strings::scan(&raw, &[]);
                    return Ok(Self {
                        path,
                        format: BinaryFormat::PythonBytecode,
                        arch: Architecture::Other,
                        bits: 64,
                        little_endian: true,
                        entry_point: 0,
                        image_base: 0,
                        sections: Vec::new(),
                        symbols: Vec::new(),
                        imports: Vec::new(),
                        libraries: Vec::new(),
                        strings,
                        go_buildinfo: None,
                        rich_header: None,
                        pyc_info: Some(pyc),
                        warnings: Vec::new(),
                        raw,
                    });
                }
                let known_magic = looks_like_known_binary(&raw);
                if known_magic {
                    return Err(Error::MalformedBinary(format!("{path:?}: {err}")));
                }
                return Err(Error::UnsupportedFormat(path));
            }
        };

        let format = match &file {
            object::File::Elf32(_) | object::File::Elf64(_) => BinaryFormat::Elf,
            object::File::Pe32(_) | object::File::Pe64(_) => BinaryFormat::Pe,
            object::File::MachO32(_) | object::File::MachO64(_) => BinaryFormat::MachO,
            object::File::Coff(_) | object::File::CoffBig(_) => BinaryFormat::Coff,
            _ => return Err(Error::UnsupportedFormat(path)),
        };
        let arch = map_arch(file.architecture());
        let bits = if file.is_64() { 64 } else { 32 };
        let image_base = file.relative_address_base();
        let mut warnings = Vec::new();

        let mut sections = Vec::new();
        for section in file.sections() {
            let name = section.name().unwrap_or("").to_owned();
            let kind = section.kind();
            let executable = matches!(kind, object::SectionKind::Text) || name == ".text";
            let writable = matches!(
                kind,
                object::SectionKind::Data | object::SectionKind::UninitializedData
            );
            let (file_offset, data) = match section.data() {
                Ok(data) => (
                    section.file_range().map(|(offset, _)| offset),
                    data.to_vec(),
                ),
                Err(err) => {
                    warnings.push(format!("could not read section '{name}': {err}"));
                    (None, Vec::new())
                }
            };
            sections.push(SectionInfo {
                name,
                address: section.address(),
                size: section.size(),
                file_offset,
                data,
                executable,
                writable,
            });
        }

        let mut symbols = Vec::new();
        let mut seen_symbols = HashSet::new();
        for symbol in file.symbols().chain(file.dynamic_symbols()) {
            let Ok(name) = symbol.name() else { continue };
            if name.is_empty() || symbol.is_undefined() || symbol.address() == 0 {
                continue;
            }
            let is_function = matches!(symbol.kind(), object::SymbolKind::Text);
            if !seen_symbols.insert((name.to_owned(), symbol.address())) {
                continue;
            }
            symbols.push(SymbolInfo {
                name: name.to_owned(),
                address: symbol.address(),
                size: symbol.size(),
                is_function,
                is_global: symbol.is_global(),
            });
        }

        let rich_header = if format == BinaryFormat::Pe {
            pe::parse_rich_header(&raw)
        } else {
            None
        };

        let pe_imports = if format == BinaryFormat::Pe {
            pe::parse_imports(&raw, image_base, bits == 64)
        } else {
            Vec::new()
        };

        let mut slot_imports: Vec<(u64, String)> = Vec::new();
        if format == BinaryFormat::Elf {
            let mut dynamic_names = std::collections::HashMap::new();
            for symbol in file.dynamic_symbols() {
                if let Ok(name) = symbol.name() {
                    dynamic_names.insert(symbol.index(), name.to_owned());
                }
            }
            if let Some(relocations) = file.dynamic_relocations() {
                for (offset, relocation) in relocations {
                    if let RelocationTarget::Symbol(index) = relocation.target() {
                        if let Some(name) = dynamic_names.get(&index) {
                            slot_imports.push((offset, name.clone()));
                        }
                    }
                }
            }
            if slot_imports.is_empty() {
                for section in file.sections() {
                    for (offset, relocation) in section.relocations() {
                        if let RelocationTarget::Symbol(index) = relocation.target() {
                            if let Some(name) = dynamic_names.get(&index) {
                                slot_imports
                                    .push((section.address().saturating_add(offset), name.clone()));
                            }
                        }
                    }
                }
            }
        }

        let mut imports = Vec::new();
        if !pe_imports.is_empty() {
            for import in pe_imports {
                imports.push(ImportInfo {
                    name: import.name,
                    library: import.library,
                    slot: Some(import.slot),
                });
            }
        } else {
            match file.imports() {
                Ok(iter) => {
                    for import in iter {
                        let Ok(import) = import else {
                            continue;
                        };
                        let name = match import.name() {
                            object::NameOrOrdinal::Name(name) => {
                                String::from_utf8_lossy(name).into_owned()
                            }
                            object::NameOrOrdinal::Ordinal(ordinal) => format!("ordinal_{ordinal}"),
                        };
                        if name.is_empty() {
                            continue;
                        }
                        let library = String::from_utf8_lossy(import.library()).into_owned();
                        let slot = slot_imports
                            .iter()
                            .find(|(_, slot_name)| *slot_name == name)
                            .map(|(address, _)| *address);
                        imports.push(ImportInfo {
                            name,
                            library,
                            slot,
                        });
                    }
                }
                Err(err) => warnings.push(format!("could not parse imports: {err}")),
            }
        }

        let mut libraries = Vec::new();
        let mut seen_libraries = HashSet::new();
        for import in &imports {
            if !import.library.is_empty() && seen_libraries.insert(import.library.clone()) {
                libraries.push(import.library.clone());
            }
        }

        let strings = strings::scan(&raw, &sections);
        let go_buildinfo = buildinfo::find_go_buildinfo(&raw);
        let mut image = Self {
            path,
            format,
            arch,
            bits,
            little_endian: file.is_little_endian(),
            entry_point: file.entry(),
            image_base,
            sections,
            symbols,
            imports,
            libraries,
            strings,
            go_buildinfo,
            rich_header,
            pyc_info: None,
            warnings,
            raw,
        };
        image.dedup_strings();
        Ok(image)
    }

    fn dedup_strings(&mut self) {
        let mut seen = HashSet::new();
        self.strings
            .retain(|s| seen.insert((s.address, s.text.clone(), s.encoding)));
    }

    /// Raw bytes of the input file.
    #[must_use]
    pub fn raw_data(&self) -> &[u8] {
        &self.raw
    }

    /// Find the section containing a virtual address.
    #[must_use]
    pub fn section_at(&self, address: u64) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|section| section.contains_address(address))
    }

    /// Read file-backed bytes at a virtual address.
    #[must_use]
    pub fn bytes_at(&self, address: u64, len: u64) -> Option<&[u8]> {
        let section = self.section_at(address)?;
        let start = usize::try_from(address.checked_sub(section.address)?).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        section.data.get(start..end)
    }

    /// Read a NUL-terminated printable string at a virtual address.
    #[must_use]
    pub fn c_string_at(&self, address: u64) -> Option<String> {
        let section = self.section_at(address)?;
        let start = usize::try_from(address.checked_sub(section.address)?).ok()?;
        let bytes = section.data.get(start..)?;
        let end = bytes.iter().position(|&b| b == 0)?;
        if end < 1 || end > 512 {
            return None;
        }
        let text = &bytes[..end];
        if !text.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return None;
        }
        String::from_utf8(text.to_vec()).ok()
    }

    /// Map a virtual address to a file offset.
    #[must_use]
    pub fn address_to_file_offset(&self, address: u64) -> Option<u64> {
        let section = self.section_at(address)?;
        let file_offset = section.file_offset?;
        let delta = address.checked_sub(section.address)?;
        let offset = file_offset.checked_add(delta)?;
        if delta < section.data.len() as u64 {
            Some(offset)
        } else {
            None
        }
    }

    /// Map a file offset to a virtual address, if the offset is mapped.
    #[must_use]
    pub fn file_offset_to_address(&self, offset: u64) -> Option<u64> {
        for section in &self.sections {
            let Some(file_offset) = section.file_offset else {
                continue;
            };
            let Some(end) = file_offset.checked_add(section.data.len() as u64) else {
                continue;
            };
            if offset >= file_offset && offset < end {
                return Some(section.address.saturating_add(offset - file_offset));
            }
        }
        None
    }

    /// Find the name of the import whose IAT/GOT slot is at `slot`.
    #[must_use]
    pub fn import_for_slot(&self, slot: u64) -> Option<&str> {
        self.imports
            .iter()
            .find(|import| import.slot == Some(slot))
            .map(|import| import.name.as_str())
    }

    /// Whether a string appears anywhere in the recovered string table.
    #[must_use]
    pub fn contains_string(&self, needle: &str) -> bool {
        self.strings.iter().any(|s| s.text.contains(needle))
    }

    /// First recovered string containing `needle`.
    #[must_use]
    pub fn find_string(&self, needle: &str) -> Option<&str> {
        self.strings
            .iter()
            .find(|s| s.text.contains(needle))
            .map(|s| s.text.as_str())
    }

    /// Whether a section with the given exact name exists.
    #[must_use]
    pub fn has_section(&self, name: &str) -> bool {
        self.sections.iter().any(|section| section.name == name)
    }

    /// Names of executable sections.
    #[must_use]
    pub fn executable_sections(&self) -> impl Iterator<Item = &SectionInfo> {
        self.sections.iter().filter(|section| section.executable)
    }
}

fn looks_like_known_binary(raw: &[u8]) -> bool {
    raw.starts_with(b"\x7fELF")
        || raw.starts_with(b"MZ")
        || raw.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || raw.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || raw.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || raw.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || raw.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.bin");
        std::fs::write(&path, []).unwrap();
        assert!(matches!(
            BinaryImage::load(&path),
            Err(Error::EmptyInput(_))
        ));
    }

    #[test]
    fn rejects_missing_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.bin");
        assert!(matches!(
            BinaryImage::load(&path),
            Err(Error::ReadInput { .. })
        ));
    }

    #[test]
    fn rejects_text_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, b"this is not a binary, just text\n").unwrap();
        assert!(matches!(
            BinaryImage::load(&path),
            Err(Error::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn recognizes_pyc_header() {
        let mut data = vec![0x55, 0x0d, 0x0d, 0x0a];
        data.extend_from_slice(&[0, 0, 0, 0]); // flags
        data.extend_from_slice(&[0; 8]); // timestamp/hash + size
        data.extend_from_slice(&[0xe3, 0, 0, 0, 0, 0, 0, 0]);
        let image = BinaryImage::from_bytes(PathBuf::from("test.pyc"), data).unwrap();
        assert_eq!(image.format, BinaryFormat::PythonBytecode);
        assert_eq!(image.pyc_info.as_ref().unwrap().version, Some("3.8"));
    }
}
