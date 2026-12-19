//! Source-language detection.
//!
//! Detection combines container metadata (sections, symbols, imports), build
//! metadata (Go buildinfo, compiler comments, Rich headers, PyInstaller
//! archives) and printable strings. Each heuristic yields weighted
//! [`Evidence`], and the per-language confidence is a noisy-OR of its evidence.

pub mod compiler;
mod heuristics;

use std::fmt;
use std::str::FromStr;

use crate::binary::BinaryImage;
use crate::error::{Error, Result};

pub use compiler::{detect_compiler, CompilerInfo};
pub use heuristics::MIN_CONFIDENCE;

/// A source language that `nocs` can detect and decompile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Language {
    /// C
    C,
    /// C++
    Cpp,
    /// Rust
    Rust,
    /// Go
    Go,
    /// Python (frozen binaries and bytecode)
    Python,
}

impl Language {
    /// Every supported language, in tie-breaking order.
    pub const ALL: [Self; 5] = [Self::C, Self::Cpp, Self::Rust, Self::Go, Self::Python];

    /// Human-readable name.
    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::C => "C",
            Self::Cpp => "C++",
            Self::Rust => "Rust",
            Self::Go => "Go",
            Self::Python => "Python",
        }
    }

    /// Stable machine-friendly identifier (also accepted by `--language`).
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Python => "python",
        }
    }

    /// File extension for reconstructed source.
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rs",
            Self::Go => "go",
            Self::Python => "py",
        }
    }

    /// Parse a language name or common alias.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "c" | "c89" | "c99" | "c11" | "c17" => Some(Self::C),
            "cpp" | "c++" | "cxx" | "cplusplus" | "cc" => Some(Self::Cpp),
            "rust" | "rs" | "rustc" => Some(Self::Rust),
            "go" | "golang" => Some(Self::Go),
            "python" | "py" | "python3" | "cpython" => Some(Self::Python),
            _ => None,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

impl FromStr for Language {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text).ok_or_else(|| Error::UnknownLanguage(text.to_owned()))
    }
}

/// One piece of detection evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    /// Language this evidence supports.
    pub language: Language,
    /// Stable signal identifier, e.g. `rust.mangled_symbols`.
    pub signal: &'static str,
    /// Human-readable explanation.
    pub description: String,
    /// Independent probability-like strength in `0.0..1.0`.
    pub strength: f32,
}

/// Detection score and evidence for one language.
#[derive(Debug, Clone, PartialEq)]
pub struct LanguageScore {
    /// The language.
    pub language: Language,
    /// Combined confidence in `0.0..=0.995`.
    pub confidence: f32,
    /// Evidence supporting this language.
    pub evidence: Vec<Evidence>,
}

/// Result of running language detection on a binary.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectionResult {
    /// Detected language, or `None` when no language reached the threshold.
    pub language: Option<Language>,
    /// Confidence of the best-scoring language.
    pub confidence: f32,
    /// Evidence for the best-scoring language, strongest first.
    pub evidence: Vec<Evidence>,
    /// Scores for every language, sorted by confidence.
    pub scores: Vec<LanguageScore>,
    /// Recovered compiler or packaging toolchain.
    pub compiler: Option<CompilerInfo>,
}

impl DetectionResult {
    /// Highest-scoring language, even if it was below the acceptance threshold.
    #[must_use]
    pub fn best_guess(&self) -> Option<&LanguageScore> {
        self.scores.first()
    }

    /// Second-best language, useful as an ambiguity diagnostic.
    #[must_use]
    pub fn runner_up(&self) -> Option<&LanguageScore> {
        self.scores.get(1)
    }
}

/// Detect the source language of a parsed binary.
#[must_use]
pub fn detect(image: &BinaryImage) -> DetectionResult {
    let mut scores: Vec<LanguageScore> = heuristics::score_all(image)
        .into_iter()
        .map(|(language, mut evidence)| {
            evidence.sort_by(|a, b| b.strength.total_cmp(&a.strength));
            let confidence = heuristics::combine(&evidence);
            LanguageScore {
                language,
                confidence,
                evidence,
            }
        })
        .collect();
    scores.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));

    let best = scores[0].clone();
    let language = (best.confidence >= MIN_CONFIDENCE).then_some(best.language);
    let compiler_language = language.unwrap_or(best.language);
    let compiler = detect_compiler(image, compiler_language);

    DetectionResult {
        language,
        confidence: best.confidence,
        evidence: best.evidence.clone(),
        scores,
        compiler,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{StringEncoding, StringRef, SymbolInfo};
    use std::path::PathBuf;

    fn image(
        format: crate::binary::BinaryFormat,
        sections: &[(&str, &[u8])],
        symbols: &[&str],
        imports: &[(&str, &str)],
        strings: &[&str],
    ) -> BinaryImage {
        let sections = sections
            .iter()
            .enumerate()
            .map(|(index, (name, data))| crate::binary::SectionInfo {
                name: (*name).to_owned(),
                address: 0x401000 + index as u64 * 0x1000,
                size: data.len() as u64,
                file_offset: Some(index as u64 * 0x1000),
                data: data.to_vec(),
                executable: *name == ".text" || *name == ".text$mn",
                writable: *name == ".data",
            })
            .collect();
        let symbols = symbols
            .iter()
            .enumerate()
            .map(|(index, name)| SymbolInfo {
                name: (*name).to_owned(),
                address: 0x401000 + index as u64 * 0x10,
                size: 16,
                is_function: true,
                is_global: true,
            })
            .collect();
        let imports = imports
            .iter()
            .map(|(name, library)| crate::binary::ImportInfo {
                name: (*name).to_owned(),
                library: (*library).to_owned(),
                slot: None,
            })
            .collect();
        let strings = strings
            .iter()
            .map(|text| StringRef {
                address: 0,
                file_offset: 0,
                text: (*text).to_owned(),
                encoding: StringEncoding::Ascii,
            })
            .collect();
        BinaryImage {
            path: PathBuf::from("synthetic.bin"),
            format,
            arch: crate::binary::Architecture::X86_64,
            bits: 64,
            little_endian: true,
            entry_point: 0x401000,
            image_base: 0x400000,
            sections,
            symbols,
            imports,
            libraries: Vec::new(),
            strings,
            go_buildinfo: None,
            rich_header: None,
            pyc_info: None,
            warnings: Vec::new(),
            raw: Vec::new(),
        }
    }

    use crate::binary::BinaryFormat as F;

    #[test]
    fn detects_c() {
        let img = image(
            F::Elf,
            &[
                (".text", b"\x90"),
                (".comment", b"GCC: (GNU) 13.2.0\0"),
                (".eh_frame", b"\0"),
            ],
            &["main"],
            &[("printf", "libc.so.6"), ("puts", "libc.so.6")],
            &[],
        );
        let result = detect(&img);
        assert_eq!(result.language, Some(Language::C));
        assert!(result.confidence > 0.8);
        assert!(result.evidence.iter().any(|e| e.signal == "c.crt_imports"));
        let compiler = result.compiler.unwrap();
        assert_eq!(compiler.name, "GCC");
        assert_eq!(compiler.version.as_deref(), Some("13.2.0"));
    }

    #[test]
    fn detects_cpp() {
        let img = image(
            F::Elf,
            &[(".text", b"\x90"), (".gcc_except_table", b"\0")],
            &["_ZN5Shape4areaEv", "_ZTV5Shape", "_ZTI5Shape", "_ZThn8_N5Shape4areaEv"],
            &[("printf", "libc.so.6")],
            &["libstdc++.so.6", "GLIBCXX_3.4.32"],
        );
        let result = detect(&img);
        assert_eq!(result.language, Some(Language::Cpp));
        assert!(result.confidence > 0.95);
        assert!(result.evidence.iter().any(|e| e.signal == "cpp.mangled_symbols"));
    }

    #[test]
    fn detects_rust() {
        let img = image(
            F::Elf,
            &[(".text", b"\x90"), (".rodata", b"\0")],
            &[
                "main",
                "_ZN5hello4main17h0123456789abcdefE",
                "_ZN5hello6helper17hfedcba9876543210E",
            ],
            &[("puts", "libc.so.6")],
            &[
                "/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0db6/library/std/src/panicking.rs",
                "rustc version 1.84.0",
            ],
        );
        let result = detect(&img);
        assert_eq!(result.language, Some(Language::Rust));
        assert!(result.confidence > 0.97);
        let compiler = result.compiler.unwrap();
        assert_eq!(compiler.name, "rustc");
        assert_eq!(compiler.version.as_deref(), Some("1.84.0"));
    }

    #[test]
    fn detects_go() {
        let img = image(
            F::Elf,
            &[(".text", b"\x90"), (".gopclntab", b"\0"), (".go.buildinfo", b"\0")],
            &["main.main", "runtime.main", "runtime.morestack_noctxt"],
            &[],
            &["go1.22.1", "runtime.gopanic", "goroutine "],
        );
        let result = detect(&img);
        assert_eq!(result.language, Some(Language::Go));
        assert!(result.confidence > 0.98);
        let compiler = result.compiler.unwrap();
        assert_eq!(compiler.name, "Go");
        assert_eq!(compiler.version.as_deref(), Some("1.22.1"));
    }

    #[test]
    fn detects_frozen_python() {
        let img = image(
            F::Pe,
            &[(".text", b"\x90")],
            &[],
            &[],
            &["PyInstaller", "PYZ-00.pyz", "_MEIPASS", "libpython3.11.so"],
        );
        let result = detect(&img);
        assert_eq!(result.language, Some(Language::Python));
        assert!(result.confidence > 0.97);
        let compiler = result.compiler.unwrap();
        assert_eq!(compiler.name, "PyInstaller");
        assert!(compiler.summary().contains("CPython 3.11"));
    }

    #[test]
    fn unknown_native_binary_stays_undetected() {
        let img = image(F::Elf, &[(".text", b"\x90")], &[], &[], &[]);
        let result = detect(&img);
        assert_eq!(result.language, None);
        assert!(result.confidence < MIN_CONFIDENCE);
    }

    #[test]
    fn language_aliases_parse() {
        assert_eq!("c++".parse::<Language>().unwrap(), Language::Cpp);
        assert_eq!("Golang".parse::<Language>().unwrap(), Language::Go);
        assert_eq!("py".parse::<Language>().unwrap(), Language::Python);
        assert!("fortran".parse::<Language>().is_err());
    }
}
