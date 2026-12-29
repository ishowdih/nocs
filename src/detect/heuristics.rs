//! Per-language scoring heuristics.
//!
//! Each heuristic contributes [`Evidence`] items with an independent strength
//! in `0.0..1.0`. Strengths are combined with a noisy-OR, which keeps the
//! confidence monotonic as evidence accumulates and saturates below 1.0.

use crate::binary::{BinaryFormat, BinaryImage};
use crate::detect::{Evidence, Language};

/// Minimum confidence for a language to be accepted as detected.
pub const MIN_CONFIDENCE: f32 = 0.45;

const DEFINITIVE: f32 = 0.95;
const STRONG: f32 = 0.85;
const MODERATE: f32 = 0.6;
const WEAK: f32 = 0.35;
const HINT: f32 = 0.2;

const PYINSTALLER_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const PYC_MAGICS: &[&[u8]] = &[
    b"\x33\x0d\x0d\x0a",
    b"\x42\x0d\x0d\x0a",
    b"\x55\x0d\x0d\x0a",
    b"\x61\x0d\x0d\x0a",
    b"\x6f\x0d\x0d\x0a",
    b"\xa7\x0d\x0d\x0a",
    b"\xcb\x0d\x0d\x0a",
    b"\xf3\x0d\x0d\x0a",
    b"\x2b\x0e\x0d\x0a",
];

fn ev(language: Language, signal: &'static str, strength: f32, description: impl Into<String>) -> Evidence {
    Evidence {
        language,
        signal,
        strength,
        description: description.into(),
    }
}

/// Read-only view over the binary used by the scoring functions.
pub struct Signals<'a> {
    pub image: &'a BinaryImage,
}

impl<'a> Signals<'a> {
    /// Wrap a binary image.
    #[must_use]
    pub fn new(image: &'a BinaryImage) -> Self {
        Self { image }
    }

    fn has_section(&self, name: &str) -> bool {
        self.image
            .sections
            .iter()
            .any(|section| section.name.eq_ignore_ascii_case(name))
    }

    fn has_string(&self, needle: &str) -> bool {
        self.image.strings.iter().any(|s| s.text.contains(needle))
    }

    fn has_any_string(&self, needles: &[&'static str]) -> Option<&'static str> {
        needles
            .iter()
            .copied()
            .find(|needle| self.has_string(needle))
    }

    fn raw_has(&self, needle: &[u8]) -> bool {
        let raw = self.image.raw_data();
        !needle.is_empty()
            && raw.len() >= needle.len()
            && raw.windows(needle.len()).any(|window| window == needle)
    }

    fn symbol_count(&self, predicate: impl Fn(&str) -> bool) -> usize {
        self.image
            .symbols
            .iter()
            .filter(|symbol| predicate(&symbol.name))
            .count()
    }

    fn import_library_matches(&self, needle_lower: &str) -> Option<String> {
        self.image
            .imports
            .iter()
            .find(|import| import.library.to_ascii_lowercase().contains(needle_lower))
            .map(|import| import.library.clone())
            .or_else(|| {
                self.image
                    .libraries
                    .iter()
                    .find(|library| library.to_ascii_lowercase().contains(needle_lower))
                    .cloned()
            })
    }

    fn imports_any(&self, names: &[&str]) -> Option<String> {
        self.image
            .imports
            .iter()
            .find(|import| {
                names
                    .iter()
                    .any(|name| import.name.as_str() == *name || import.name.starts_with(name))
            })
            .map(|import| import.name.clone())
    }
}

/// Combine evidence strengths with a noisy-OR.
#[must_use]
pub fn combine(evidence: &[Evidence]) -> f32 {
    let product: f64 = evidence
        .iter()
        .map(|item| 1.0 - f64::from(item.strength.clamp(0.0, 0.999)))
        .product();
    ((1.0 - product).clamp(0.0, 0.995)) as f32
}

fn is_native(image: &BinaryImage) -> bool {
    matches!(
        image.format,
        BinaryFormat::Elf | BinaryFormat::Pe | BinaryFormat::MachO | BinaryFormat::Coff
    )
}

/// Whether stronger C++/Rust toolchain evidence makes the generic C native
/// toolchain hint redundant.
fn has_cpp_or_rust_toolchain(image: &BinaryImage) -> bool {
    image.has_section(".rustc")
        || image.contains_string("rustc version ")
        || image.contains_string("libstdc++")
        || image.contains_string("libc++")
        || image.contains_string("msvcp")
        || image.symbols.iter().any(|symbol| {
            looks_rust_mangled(&symbol.name) || looks_cpp_mangled(&symbol.name)
        })
        || image.imports.iter().any(|import| {
            let library = import.library.to_ascii_lowercase();
            ["libstdc++", "libc++", "msvcp", "libc++abi"]
                .iter()
                .any(|needle| library.contains(needle))
        })
}

/// Whether a symbol name uses Rust's legacy or v0 mangling with its hash marker.
#[must_use]
pub fn looks_rust_mangled(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches('_');
    if let Some(rest) = trimmed.strip_prefix("ZN") {
        if let Some(position) = rest.rfind("17h") {
            let tail = &rest[position + 3..];
            return tail.len() == 17
                && tail.ends_with('E')
                && tail[..16].chars().all(|c| c.is_ascii_hexdigit());
        }
        false
    } else if raw.starts_with('_') {
        if let Some(rest) = trimmed.strip_prefix('R') {
            rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        } else {
            false
        }
    } else {
        false
    }
}

/// Whether an Itanium-mangled name demangles to something recognizably C++.
#[must_use]
pub fn looks_cpp_mangled(raw: &str) -> bool {
    if looks_rust_mangled(raw) {
        return false;
    }
    if raw.starts_with('?') {
        return raw.len() > 4;
    }
    let stripped = raw.strip_prefix("__Z").map(|rest| format!("_Z{rest}"));
    let candidate = stripped.as_deref().unwrap_or(raw);
    if !candidate.starts_with("_Z") {
        return false;
    }
    match cpp_demangle::Symbol::new(candidate) {
        Ok(symbol) => match symbol.demangle() {
            Ok(name) => {
                name.contains("::")
                    || name.contains("operator")
                    || name.contains('<')
                    || name.contains('~')
                    || name.starts_with("vtable for ")
                    || name.starts_with("typeinfo for ")
            }
            Err(_) => false,
        },
        Err(_) => false,
    }
}

/// Score C.
pub fn score_c(signals: &Signals<'_>) -> Vec<Evidence> {
    let image = signals.image;
    let mut out = Vec::new();
    if !is_native(image) {
        return out;
    }
    let has_code = image.executable_sections().next().is_some();
    if has_code {
        out.push(ev(
            Language::C,
            "native.code",
            HINT,
            format!(
                "native {} executable with machine-code sections",
                image.format.name()
            ),
        ));
    }
    const LIBC_IMPORTS: &[&str] = &[
        "printf",
        "fprintf",
        "sprintf",
        "snprintf",
        "puts",
        "putchar",
        "getchar",
        "scanf",
        "malloc",
        "calloc",
        "realloc",
        "free",
        "memcpy",
        "memmove",
        "memset",
        "memcmp",
        "strlen",
        "strcpy",
        "strncpy",
        "strcmp",
        "strncmp",
        "exit",
        "abort",
        "atexit",
        "fopen",
        "fclose",
        "fgets",
        "fputs",
        "fread",
        "fwrite",
        "qsort",
        "strtol",
        "atoi",
        "getenv",
        "system",
        "__libc_start_main",
        "__isoc99_scanf",
        "__isoc23_scanf",
        "__cxa_atexit",
    ];
    if let Some(name) = signals.imports_any(LIBC_IMPORTS) {
        out.push(ev(
            Language::C,
            "c.crt_imports",
            MODERATE,
            format!("imports C runtime symbols (e.g. `{name}`)"),
        ));
    }
    for library_needle in ["msvcrt", "ucrtbase", "api-ms-win-crt", "libc.so", "libsystem", "crtdll"] {
        if let Some(library) = signals.import_library_matches(library_needle) {
            out.push(ev(
                Language::C,
                "c.crt_library",
                MODERATE,
                format!("links against the C runtime library `{library}`"),
            ));
            break;
        }
    }
    if signals.symbol_count(|name| name == "main") > 0
        || signals.symbol_count(|name| name == "_main") > 0
    {
        out.push(ev(
            Language::C,
            "c.main_symbol",
            WEAK,
            "unmangled `main` symbol present",
        ));
    }
    let has_comment = image.sections.iter().any(|section| {
        section.name == ".comment"
            && String::from_utf8_lossy(&section.data).contains("GCC:")
    }) || image
        .sections
        .iter()
        .any(|section| {
            section.name == ".comment"
                && String::from_utf8_lossy(&section.data).contains("clang version")
        });
    if (has_comment || image.rich_header.is_some()) && !has_cpp_or_rust_toolchain(image) {
        let toolchain = if image.rich_header.is_some() && !has_comment {
            "MSVC toolchain fingerprint"
        } else {
            "GCC/Clang compiler comment"
        };
        out.push(ev(
            Language::C,
            "c.native_toolchain",
            WEAK,
            format!("{toolchain} without higher-level runtime metadata"),
        ));
    }
    if signals.has_section(".eh_frame") || signals.has_section(".pdata") {
        out.push(ev(
            Language::C,
            "c.unwind_tables",
            0.15,
            "native unwind tables present",
        ));
    }
    out
}

/// Score C++.
pub fn score_cpp(signals: &Signals<'_>) -> Vec<Evidence> {
    let image = signals.image;
    let mut out = Vec::new();
    if !is_native(image) {
        return out;
    }
    let cpp_symbols = signals.symbol_count(looks_cpp_mangled);
    if cpp_symbols > 0 {
        let sample = image
            .symbols
            .iter()
            .find(|symbol| looks_cpp_mangled(&symbol.name))
            .map(|symbol| symbol.name.as_str())
            .unwrap_or("?");
        let strength = if cpp_symbols >= 5 { 0.93 } else { STRONG };
        out.push(ev(
            Language::Cpp,
            "cpp.mangled_symbols",
            strength,
            format!("{cpp_symbols} C++-mangled symbol(s) (e.g. `{sample}`)"),
        ));
    }
    for needle in ["libstdc++", "libc++", "msvcp", "libc++abi", "msvcr120"] {
        if let Some(library) = signals.import_library_matches(needle) {
            out.push(ev(
                Language::Cpp,
                "cpp.runtime_library",
                STRONG,
                format!("links against the C++ runtime `{library}`"),
            ));
            break;
        }
    }
    for needle in ["GLIBCXX_", "CXXABI_", "libstdc++.so", "libc++.so", "libc++abi"] {
        if signals.has_string(needle) {
            out.push(ev(
                Language::Cpp,
                "cpp.runtime_strings",
                0.75,
                format!("embedded C++ runtime identifier `{needle}`"),
            ));
            break;
        }
    }
    if signals.has_string("__gxx_personality") || signals.has_string("__cxx11") {
        out.push(ev(
            Language::Cpp,
            "cpp.abi_markers",
            0.55,
            "Itanium C++ ABI marker strings (e.g. `__cxx11`, `__gxx_personality`)",
        ));
    }
    if let Some(name) = signals.imports_any(&[
        "__gxx_personality_v0",
        "__cxa_throw",
        "__cxa_begin_catch",
        "__cxa_end_catch",
        "__cxa_rethrow",
        "__cxa_pure_virtual",
        "__cxa_deleted_virtual",
    ]) {
        out.push(ev(
            Language::Cpp,
            "cpp.exception_imports",
            STRONG,
            format!("C++ exception/runtime import `{name}`"),
        ));
    }
    if let Some(text) = image
        .strings
        .iter()
        .find(|s| s.text.contains(".?AV") || s.text.contains(".?AU"))
    {
        out.push(ev(
            Language::Cpp,
            "cpp.rtti_descriptors",
            STRONG,
            format!("MSVC RTTI type descriptor `{}`", trim_sample(&text.text, 48)),
        ));
    }
    if signals.has_string("std::") || signals.has_string("operator new") || signals.has_string("operator delete")
    {
        out.push(ev(
            Language::Cpp,
            "cpp.std_strings",
            0.5,
            "C++ standard-library names appear in strings",
        ));
    }
    if signals.has_section(".gcc_except_table") {
        out.push(ev(
            Language::Cpp,
            "cpp.except_table",
            0.3,
            "`.gcc_except_table` section present (C++ exception handling)",
        ));
    }
    out
}

fn trim_sample(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

/// Score Rust.
pub fn score_rust(signals: &Signals<'_>) -> Vec<Evidence> {
    let image = signals.image;
    let mut out = Vec::new();
    if !is_native(image) {
        return out;
    }
    if image.has_section(".rustc") {
        out.push(ev(
            Language::Rust,
            "rust.section_rustc",
            DEFINITIVE,
            "ELF `.rustc` metadata section present",
        ));
    }
    let has_rustc_version = signals.has_string("rustc version ");
    let comment_version = image.sections.iter().any(|section| {
        section.name == ".comment" && String::from_utf8_lossy(&section.data).contains("rustc version")
    });
    if has_rustc_version || comment_version {
        out.push(ev(
            Language::Rust,
            "rust.rustc_version",
            DEFINITIVE,
            "`rustc version` toolchain string embedded in the binary",
        ));
    }
    let rust_symbols = signals.symbol_count(looks_rust_mangled);
    if rust_symbols > 0 {
        let sample = image
            .symbols
            .iter()
            .find(|symbol| looks_rust_mangled(&symbol.name))
            .map(|symbol| symbol.name.as_str())
            .unwrap_or("?");
        out.push(ev(
            Language::Rust,
            "rust.mangled_symbols",
            DEFINITIVE,
            format!("{rust_symbols} Rust-mangled symbol(s) (e.g. `{sample}`)"),
        ));
    }
    const RUNTIME_SYMBOLS: &[&str] = &[
        "rust_eh_personality",
        "rust_begin_unwind",
        "rust_panic",
        "__rust_alloc",
        "__rust_dealloc",
        "__rust_realloc",
        "__rust_probestack",
        "__rust_alloc_error_handler",
    ];
    if let Some(name) = image
        .symbols
        .iter()
        .map(|symbol| symbol.name.as_str())
        .find(|name| RUNTIME_SYMBOLS.contains(name) || name.starts_with("__rust_"))
    {
        out.push(ev(
            Language::Rust,
            "rust.runtime_symbols",
            STRONG,
            format!("Rust runtime symbol `{name}`"),
        ));
    }
    if signals.has_string("/rustc/") {
        out.push(ev(
            Language::Rust,
            "rust.rustc_paths",
            0.9,
            "source paths start with `/rustc/<commit>/` (Rust standard library)",
        ));
    }
    if let Some(marker) = signals.has_any_string(&[
        "library/core/src/",
        "library/std/src/",
        "library/alloc/src/",
        "library/proc_macro/src/",
    ]) {
        out.push(ev(
            Language::Rust,
            "rust.stdlib_source_paths",
            STRONG,
            format!("Rust standard-library source path (`{marker}`)"),
        ));
    }
    if let Some(marker) = signals.has_any_string(&[
        "rust_begin_unwind",
        "rust_panic",
        "rust_eh_personality",
        "panicked at ",
        "RUST_BACKTRACE",
    ]) {
        out.push(ev(
            Language::Rust,
            "rust.panic_strings",
            0.6,
            format!("Rust panic/runtime string (`{marker}`)"),
        ));
    }
    if let Some(marker) = signals.has_any_string(&[
        "core::panicking::",
        "std::rt::",
        "core::fmt::",
        "alloc::string::",
    ]) {
        out.push(ev(
            Language::Rust,
            "rust.paths",
            0.6,
            format!("Rust library path in symbol/message text (`{marker}`)"),
        ));
    }
    out
}

/// Score Go.
pub fn score_go(signals: &Signals<'_>) -> Vec<Evidence> {
    let image = signals.image;
    let mut out = Vec::new();
    if !is_native(image) {
        return out;
    }
    if image.has_section(".gopclntab") {
        out.push(ev(
            Language::Go,
            "go.pclntab",
            DEFINITIVE,
            "Go runtime metadata section `.gopclntab` present",
        ));
    }
    if image.has_section(".go.buildinfo") || image.go_buildinfo.is_some() {
        out.push(ev(
            Language::Go,
            "go.buildinfo",
            DEFINITIVE,
            "Go build metadata (`Go buildinf:` / `.go.buildinfo`) present",
        ));
    }
    if let Some(section) = [".gosymtab", ".noptrdata", ".typelink", ".note.go.buildid", ".itablink"]
        .iter()
        .find(|name| image.has_section(name))
    {
        out.push(ev(
            Language::Go,
            "go.runtime_sections",
            STRONG,
            format!("Go runtime section `{section}` present"),
        ));
    }
    let go_symbols = signals.symbol_count(|name| {
        name.starts_with("runtime.")
            || name.starts_with("main.")
            || name.starts_with("internal/")
            || name.starts_with("type:.")
            || name.starts_with("go:itab.")
            || name == "main.main"
    });
    if go_symbols >= 3 {
        let sample = image
            .symbols
            .iter()
            .find(|symbol| symbol.name.starts_with("runtime."))
            .map(|symbol| symbol.name.as_str())
            .unwrap_or("main.main");
        out.push(ev(
            Language::Go,
            "go.symbols",
            0.9,
            format!("{go_symbols} Go-style symbols (e.g. `{sample}`)"),
        ));
    } else if go_symbols > 0 {
        let sample = image
            .symbols
            .iter()
            .find(|symbol| symbol.name.starts_with("main.") || symbol.name.starts_with("runtime."))
            .map(|symbol| symbol.name.as_str())
            .unwrap_or("?");
        out.push(ev(
            Language::Go,
            "go.symbols_few",
            0.55,
            format!("Go-style symbol `{sample}`"),
        ));
    }
    if signals.has_string("runtime.gopanic") || signals.has_string("runtime.morestack") {
        out.push(ev(
            Language::Go,
            "go.runtime_strings",
            MODERATE,
            "Go runtime strings (`runtime.gopanic`/`runtime.morestack`)",
        ));
    }
    if signals.has_string("goroutine ") && signals.has_string(" [running]:") {
        out.push(ev(
            Language::Go,
            "go.goroutine_dump",
            MODERATE,
            "Go goroutine stack-dump strings present",
        ));
    }
    if let Some(version) = image
        .strings
        .iter()
        .filter_map(|s| s.text.strip_prefix("go1."))
        .map(|rest| format!("go1.{rest}"))
        .find(|text| {
            text.len() >= 5 && text.as_bytes()[4].is_ascii_digit()
        })
    {
        out.push(ev(
            Language::Go,
            "go.version_string",
            0.5,
            format!("Go toolchain version string `{}`", trim_sample(&version, 24)),
        ));
    }
    out
}

/// Score Python (frozen applications and bytecode).
pub fn score_python(signals: &Signals<'_>) -> Vec<Evidence> {
    let image = signals.image;
    let mut out = Vec::new();
    if image.pyc_info.is_some() {
        out.push(ev(
            Language::Python,
            "python.pyc_magic",
            DEFINITIVE,
            "CPython bytecode header magic",
        ));
    }
    if signals.raw_has(PYINSTALLER_COOKIE) {
        out.push(ev(
            Language::Python,
            "python.pyinstaller_cookie",
            DEFINITIVE,
            "PyInstaller archive cookie (`MEI\\014\\013\\012\\013\\016`)",
        ));
    }
    if let Some(marker) = signals.has_any_string(&[
        "PyInstaller",
        "pyi-runtime-tmpdir",
        "_MEIPASS",
        "PYZ-00.pyz",
        "pyimod",
        "pyi_",
    ]) {
        out.push(ev(
            Language::Python,
            "python.pyinstaller_strings",
            DEFINITIVE,
            format!("PyInstaller bootloader/archive string (`{marker}`)"),
        ));
    }
    if let Some(marker) = signals.has_any_string(&["Nuitka", "NUITKA_", "__nuitka"]) {
        out.push(ev(
            Language::Python,
            "python.nuitka_strings",
            DEFINITIVE,
            format!("Nuitka compiler marker (`{marker}`)"),
        ));
    }
    for needle in ["python3", "libpython"] {
        if let Some(import) = image.imports.iter().find(|import| {
            import.name.to_ascii_lowercase().contains(needle)
                || import.library.to_ascii_lowercase().contains(needle)
        }) {
            let detail = if import.library.is_empty() {
                import.name.clone()
            } else {
                format!("{} from {}", import.name, import.library)
            };
            out.push(ev(
                Language::Python,
                "python.runtime_import",
                STRONG,
                format!("imports the CPython runtime (`{detail}`)"),
            ));
            break;
        }
    }
    if let Some(marker) = signals.has_any_string(&[
        "libpython",
        "python3.",
        "python310.dll",
        "python311.dll",
        "python312.dll",
        "python313.dll",
        "python314.dll",
    ]) {
        out.push(ev(
            Language::Python,
            "python.runtime_strings",
            MODERATE,
            format!("embedded CPython runtime string (`{marker}`)"),
        ));
    }
    let py_symbols = signals.symbol_count(|name| {
        name.starts_with("Py_Initialize")
            || name.starts_with("Py_Main")
            || name.starts_with("PyRun_")
            || name.starts_with("PyEval_")
            || name.starts_with("PyImport_")
            || name.starts_with("PyMarshal_")
            || name.starts_with("PyObject_Call")
    });
    if py_symbols > 0 {
        out.push(ev(
            Language::Python,
            "python.embedded_symbols",
            STRONG,
            format!("{py_symbols} CPython API symbol(s) (e.g. `Py_Initialize`)"),
        ));
    }
    if let Some(marker) = signals.has_any_string(&[
        "Py_Initialize",
        "PyRun_SimpleString",
        "PyImport_ImportModule",
        "PyObject_Call",
        "PyMarshal_ReadObject",
    ]) {
        out.push(ev(
            Language::Python,
            "python.api_strings",
            MODERATE,
            format!("embedded CPython API reference (`{marker}`)"),
        ));
    }
    if let Some(marker) = signals.has_any_string(&[
        "site-packages",
        "pkg_resources",
        "importlib._bootstrap",
        "zipimport",
    ]) {
        out.push(ev(
            Language::Python,
            "python.module_strings",
            0.45,
            format!("Python runtime/package string (`{marker}`)"),
        ));
    }
    if image.pyc_info.is_none()
        && PYC_MAGICS
            .iter()
            .any(|magic| signals.raw_has(magic))
    {
        out.push(ev(
            Language::Python,
            "python.embedded_pyc",
            MODERATE,
            "embedded CPython bytecode magic found in binary data",
        ));
    }
    out
}

/// Score evidence for every language.
#[must_use]
pub fn score_all(image: &BinaryImage) -> Vec<(Language, Vec<Evidence>)> {
    let signals = Signals::new(image);
    vec![
        (Language::C, score_c(&signals)),
        (Language::Cpp, score_cpp(&signals)),
        (Language::Rust, score_rust(&signals)),
        (Language::Go, score_go(&signals)),
        (Language::Python, score_python(&signals)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noisy_or_is_monotonic_and_saturating() {
        let one = vec![ev(Language::C, "a", 0.5, "a")];
        let two = vec![ev(Language::C, "a", 0.5, "a"), ev(Language::C, "b", 0.5, "b")];
        assert!((combine(&one) - 0.5).abs() < 1e-6);
        assert!((combine(&two) - 0.75).abs() < 1e-6);
        assert!(combine(&[]) == 0.0);
        let many: Vec<_> = (0..50).map(|_| ev(Language::C, "x", 0.95, "x")).collect();
        assert!(combine(&many) <= 0.995);
    }

    #[test]
    fn recognizes_rust_mangling() {
        assert!(looks_rust_mangled("_ZN4core3fmt5write17h1234567890abcdefE"));
        assert!(looks_rust_mangled("__ZN5hello4main17h0123456789abcdefE"));
        assert!(looks_rust_mangled("_RNvCs1234_5hello4main"));
        assert!(!looks_rust_mangled("_ZN3foo3barEv"));
        assert!(!looks_rust_mangled("_ZN4core3fmt5write17h1234E"));
        assert!(!looks_rust_mangled("main"));
    }

    #[test]
    fn recognizes_cpp_mangling() {
        assert!(looks_cpp_mangled("_ZN5Shape4areaEv"));
        assert!(looks_cpp_mangled("_ZTV5Shape"));
        assert!(looks_cpp_mangled("_ZSt4cout"));
        assert!(!looks_cpp_mangled("_ZN4core3fmt5write17h1234567890abcdefE"));
        assert!(!looks_cpp_mangled("plain_c_symbol"));
        assert!(looks_cpp_mangled("?func@@YAHXZ"));
    }

    fn bare_image(format: BinaryFormat) -> BinaryImage {
        BinaryImage {
            path: "synthetic".into(),
            format,
            arch: crate::binary::Architecture::X86_64,
            bits: 64,
            little_endian: true,
            entry_point: 0,
            image_base: 0,
            sections: Vec::new(),
            symbols: Vec::new(),
            imports: Vec::new(),
            libraries: Vec::new(),
            strings: Vec::new(),
            go_buildinfo: None,
            rich_header: None,
            pyc_info: None,
            warnings: Vec::new(),
            raw: Vec::new(),
        }
    }

    #[test]
    fn native_toolchain_hint_yields_to_cpp_markers() {
        let mut image = bare_image(BinaryFormat::Elf);
        image.sections.push(crate::binary::SectionInfo {
            name: ".comment".to_owned(),
            address: 0,
            size: 16,
            file_offset: Some(0),
            data: b"GCC: (GNU) 13.2.0\0".to_vec(),
            executable: false,
            writable: false,
        });
        image.symbols.push(crate::binary::SymbolInfo {
            name: "_ZN5Shape4areaEv".to_owned(),
            address: 0x1000,
            size: 1,
            is_function: true,
            is_global: true,
        });
        let evidence = score_c(&Signals::new(&image));
        assert!(!evidence
            .iter()
            .any(|item| item.signal == "c.native_toolchain"));
    }

    #[test]
    fn known_pyc_header_suppresses_embedded_magic_hint() {
        let mut image = bare_image(BinaryFormat::Elf);
        image.pyc_info = Some(crate::binary::PycInfo {
            magic: [0xcb, 0x0d, 0x0d, 0x0a],
            version: Some("3.12"),
            flags: 0,
        });
        image.raw = vec![0xcb, 0x0d, 0x0d, 0x0a];
        let evidence = score_python(&Signals::new(&image));
        assert!(evidence
            .iter()
            .any(|item| item.signal == "python.pyc_magic"));
        assert!(!evidence
            .iter()
            .any(|item| item.signal == "python.embedded_pyc"));
    }
}
