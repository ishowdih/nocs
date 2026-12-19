//! Symbol demangling, identifier sanitization and function classification.

use crate::binary::BinaryFormat;
use crate::decompile::ir::FunctionClass;
use crate::detect::Language;

/// Convert a raw symbol name into a display name for the detected language.
#[must_use]
pub fn demangle_symbol(language: Language, raw: &str, format: BinaryFormat) -> String {
    let raw = strip_import_decoration(raw);
    match language {
        Language::Rust => rust_demangle(raw).unwrap_or_else(|| raw.to_owned()),
        Language::Cpp => {
            let candidate = raw.split('@').next().unwrap_or(raw);
            if candidate.starts_with('?') {
                candidate.to_owned()
            } else if let Some(demangled) = cpp_demangle_name(candidate) {
                demangled
            } else if format == BinaryFormat::MachO {
                candidate.strip_prefix('_').unwrap_or(candidate).to_owned()
            } else {
                candidate.to_owned()
            }
        }
        Language::Go => {
            let name = raw.replace('\u{b7}', ".");
            if format == BinaryFormat::MachO {
                name.strip_prefix('_').unwrap_or(&name).to_owned()
            } else {
                name
            }
        }
        Language::C => {
            if format == BinaryFormat::MachO {
                raw.strip_prefix('_').unwrap_or(raw).to_owned()
            } else {
                raw.to_owned()
            }
        }
        Language::Python => raw.to_owned(),
    }
}

/// Remove PE/COFF import-library decoration such as `__imp_Sleep`.
fn strip_import_decoration(raw: &str) -> &str {
    raw.strip_prefix("__imp_")
        .or_else(|| raw.strip_prefix("_imp_"))
        .unwrap_or(raw)
}

fn rust_demangle(raw: &str) -> Option<String> {
    if let Ok(symbol) = rustc_demangle::try_demangle(raw) {
        return Some(format!("{symbol:#}"));
    }
    let trimmed = raw.trim_start_matches('_');
    if trimmed.starts_with("ZN") || (raw.starts_with('_') && trimmed.starts_with('R')) {
        if let Ok(symbol) = rustc_demangle::try_demangle(trimmed) {
            return Some(format!("{symbol:#}"));
        }
    }
    None
}

fn cpp_demangle_name(raw: &str) -> Option<String> {
    let candidate = normalize_itanium(raw)?;
    let symbol = cpp_demangle::Symbol::new(candidate).ok()?;
    // Keep parameter types so overloads remain distinct, but omit return
    // types and strip an empty parameter list for readability.
    let options = cpp_demangle::DemangleOptions::default().no_return_type();
    let demangled = symbol.demangle_with_options(&options).ok()?;
    let cleaned = demangled
        .strip_suffix("()")
        .map_or_else(|| demangled.clone(), |stripped| stripped.to_owned());
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn normalize_itanium(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches('_');
    let rest = trimmed.strip_prefix('Z')?;
    Some(format!("_Z{rest}"))
}

/// Turn an arbitrary display name into a valid ASCII identifier.
#[must_use]
pub fn sanitize_identifier(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("symbol");
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

/// Whether a name is an x86/x86-64 register (used to distinguish registers
/// from recovered local variables).
#[must_use]
pub fn is_register_name(name: &str) -> bool {
    const FIXED: &[&str] = &[
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "rflags", "eflags",
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx",
        "si", "di", "bp", "sp", "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil",
        "bpl", "spl", "cs", "ds", "es", "fs", "gs", "ss", "st0", "st1", "st2", "st3", "st4",
        "st5", "st6", "st7", "mxcsr",
    ];
    if FIXED.contains(&name) {
        return true;
    }
    for prefix in ["xmm", "ymm", "zmm"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
        }
    }
    if let Some(rest) = name.strip_prefix('r') {
        let (number, suffix) = if let Some(number) = rest.strip_suffix('d') {
            (number, "d")
        } else if let Some(number) = rest.strip_suffix('w') {
            (number, "w")
        } else if let Some(number) = rest.strip_suffix('b') {
            (number, "b")
        } else {
            (rest, "")
        };
        let valid_number = matches!(number, "8" | "9" | "10" | "11" | "12" | "13" | "14" | "15");
        return valid_number && matches!(suffix, "" | "d" | "w" | "b");
    }
    false
}

/// Classify a recovered function as entry, user, or runtime/boilerplate.
#[must_use]
pub fn classify_function(language: Language, display: &str, raw: Option<&str>) -> FunctionClass {
    let raw = raw.unwrap_or(display);
    match language {
        Language::Rust => classify_rust(display),
        Language::Cpp => classify_cpp(display, raw),
        Language::Go => classify_go(display),
        Language::C => classify_c(display),
        Language::Python => FunctionClass::User,
    }
}

fn classify_rust(display: &str) -> FunctionClass {
    if display == "main"
        || (display.ends_with("::main") && !display.contains('<') && !is_rust_stdlib(display))
    {
        return FunctionClass::Entry;
    }
    if is_rust_stdlib(display) {
        FunctionClass::Runtime
    } else {
        FunctionClass::User
    }
}

fn is_rust_stdlib(display: &str) -> bool {
    let first = display.split("::").next().unwrap_or("");
    if display.starts_with('<') {
        return true;
    }
    matches!(
        first,
        "core"
            | "std"
            | "alloc"
            | "proc_macro"
            | "test"
            | "compiler_builtins"
            | "panic_unwind"
            | "panic_abort"
            | "unwind"
            | "addr2line"
            | "gimli"
            | "object"
            | "miniz_oxide"
            | "adler"
            | "hashbrown"
            | "rustc_demangle"
            | "memchr"
            | "libc"
    ) || first.starts_with("__rust")
        || first.starts_with("rust_")
        || first.starts_with("__rdl_")
        || first.starts_with("__rg_")
}

fn classify_cpp(display: &str, raw: &str) -> FunctionClass {
    if display == "main" || display.trim_start_matches('_') == "main" {
        return FunctionClass::Entry;
    }
    if is_cpp_runtime(display, raw) {
        FunctionClass::Runtime
    } else {
        FunctionClass::User
    }
}

fn is_cpp_runtime(display: &str, raw: &str) -> bool {
    let raw = raw.split('@').next().unwrap_or(raw);
    let raw_trimmed = raw.trim_start_matches('_');
    let runtime_prefixes = [
        "std::",
        "__gnu_cxx::",
        "__cxxabiv1::",
        "__gnu_debug::",
        "__gnu::",
        "operator new",
        "operator delete",
        "vtable for ",
        "typeinfo",
        "VTT for ",
        "construction vtable for ",
        "guard variable for ",
        "non-virtual thunk to ",
        "virtual thunk to ",
        "covariant return thunk to ",
        "__cxa_",
        "__gxx_",
        "__static_initialization",
        "__gnu_",
        "_Unwind_",
        "__gcc_",
        "__register_frame",
        "__deregister_frame",
        "__libc_",
        "__mingw_",
        "___mingw_",
        "__tmainCRTStartup",
        "mainCRTStartup",
        "WinMainCRTStartup",
        "wWinMainCRTStartup",
        "wmainCRTStartup",
        "_pei386_runtime_relocator",
        "__do_global_",
        "__dyn_tls_",
        "__tlregdtor",
        "__scrt_",
        "_scrt_",
    ];
    if runtime_prefixes
        .iter()
        .any(|prefix| display.starts_with(prefix))
    {
        return true;
    }
    let runtime_exact = [
        "_start",
        "__start",
        "_start_",
        "__libc_start_main",
        "frame_dummy",
        "register_tm_clones",
        "deregister_tm_clones",
        "register_frame_info",
        "deregister_frame_info",
        "_init",
        "_fini",
        "atexit",
        "__security_init_cookie",
        "__security_check_cookie",
        "__chkstk",
        "_alloca",
    ];
    if runtime_exact.contains(&display) || runtime_exact.contains(&raw_trimmed) {
        return true;
    }
    let raw_prefixes = [
        "_GLOBAL__sub_I",
        "_GLOBAL__sub_D",
        "_GLOBAL__I_",
        "_GLOBAL__D_",
        "__static_initialization",
        "__cxa_",
        "__gxx_",
        "_Unwind_",
        "__gcc_personality",
        "__mingw_",
        "___mingw_",
        "_pei386_runtime_relocator",
        "__dyn_tls_",
    ];
    raw_prefixes.iter().any(|prefix| raw_trimmed.starts_with(prefix))
        || raw.contains("_GLOBAL__sub_I")
        || raw.contains("__static_initialization")
        || raw.contains("@std@@")
        || raw.contains("@__cxx")
        || raw_trimmed.starts_with("??_")
}

fn classify_go(display: &str) -> FunctionClass {
    if display == "main.main" || display == "main" {
        return FunctionClass::Entry;
    }
    if display.starts_with("main.") {
        return FunctionClass::User;
    }
    if is_go_stdlib(display) {
        FunctionClass::Runtime
    } else {
        FunctionClass::User
    }
}

fn is_go_stdlib(display: &str) -> bool {
    if display.starts_with("type:") || display.starts_with("go:") {
        return true;
    }
    let first = display
        .split(['.', '/'])
        .next()
        .unwrap_or("");
    matches!(
        first,
        "runtime"
            | "internal"
            | "sync"
            | "syscall"
            | "os"
            | "fmt"
            | "strconv"
            | "reflect"
            | "unicode"
            | "time"
            | "errors"
            | "io"
            | "math"
            | "sort"
            | "slices"
            | "maps"
            | "context"
            | "bytes"
            | "strings"
            | "bufio"
            | "path"
            | "encoding"
            | "compress"
            | "crypto"
            | "net"
            | "database"
            | "debug"
            | "html"
            | "image"
            | "index"
            | "log"
            | "mime"
            | "plugin"
            | "regexp"
            | "testing"
            | "text"
            | "vendor"
            | "unique"
            | "weak"
            | "arena"
            | "iter"
            | "cmp"
            | "hash"
            | "embed"
            | "flag"
            | "archive"
            | "builtin"
            | "wasm"
    )
}

fn classify_c(display: &str) -> FunctionClass {
    if display == "main" {
        return FunctionClass::Entry;
    }
    let runtime = display.starts_with('_')
        || display.starts_with('.')
        || display.contains("CRTStartup")
        || matches!(
            display,
            "frame_dummy"
                | "register_tm_clones"
                | "deregister_tm_clones"
                | "atexit"
                | "register_frame_info"
                | "deregister_frame_info"
                | "__do_global_dtors_aux"
        );
    if runtime {
        FunctionClass::Runtime
    } else {
        FunctionClass::User
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_rust_symbols() {
        let name = demangle_symbol(
            Language::Rust,
            "_ZN5hello6helper17h0123456789abcdefE",
            BinaryFormat::Elf,
        );
        assert_eq!(name, "hello::helper");
    }

    #[test]
    fn demangles_cpp_symbols() {
        let name = demangle_symbol(Language::Cpp, "_ZN5Shape4areaEv", BinaryFormat::Elf);
        assert_eq!(name, "Shape::area");
        let vtable = demangle_symbol(Language::Cpp, "_ZTV5Shape", BinaryFormat::Elf);
        assert!(vtable.contains("vtable for Shape"));
    }

    #[test]
    fn demangles_imported_cpp_names_and_parameterized_functions() {
        assert_eq!(
            demangle_symbol(
                Language::Cpp,
                "__imp__ZN5Shape4areaEv",
                BinaryFormat::Pe
            ),
            "Shape::area"
        );
        let resize = demangle_symbol(Language::Cpp, "_ZN5Shape6resizeEi", BinaryFormat::Elf);
        assert!(resize.starts_with("Shape::resize("), "got {resize}");
        assert!(resize.contains("int"), "got {resize}");
        let runtime = demangle_symbol(
            Language::Cpp,
            "_ZNSo9_M_insertIdEERSoT_",
            BinaryFormat::Elf,
        );
        assert!(runtime.starts_with("std::"), "got {runtime}");
    }

    #[test]
    fn classifies_mingw_and_std_runtime_boilerplate() {
        assert_eq!(
            classify_function(Language::Cpp, "__tmainCRTStartup", Some("__tmainCRTStartup")),
            FunctionClass::Runtime
        );
        assert_eq!(
            classify_function(
                Language::Cpp,
                "std::ostream::_M_insert<double>(double)",
                Some("_ZNSo9_M_insertIdEERSoT_")
            ),
            FunctionClass::Runtime
        );
        assert_eq!(
            classify_function(Language::Cpp, "GetProcessIdByName", Some("_Z18GetProcessIdByNamePKw")),
            FunctionClass::User
        );
    }

    #[test]
    fn strips_macho_underscore_for_c() {
        assert_eq!(
            demangle_symbol(Language::C, "_helper", BinaryFormat::MachO),
            "helper"
        );
        assert_eq!(
            demangle_symbol(Language::C, "_helper", BinaryFormat::Elf),
            "_helper"
        );
    }

    #[test]
    fn sanitizes_identifiers() {
        assert_eq!(sanitize_identifier("std::vector<int>"), "std__vector_int_");
        assert_eq!(sanitize_identifier("123abc"), "_123abc");
        assert_eq!(sanitize_identifier(""), "symbol");
    }

    #[test]
    fn detects_register_names() {
        assert!(is_register_name("rax"));
        assert!(is_register_name("rdi"));
        assert!(is_register_name("r12d"));
        assert!(is_register_name("xmm0"));
        assert!(!is_register_name("var_4"));
        assert!(!is_register_name("r16"));
    }

    #[test]
    fn classifies_functions() {
        assert_eq!(classify_function(Language::C, "main", Some("main")), FunctionClass::Entry);
        assert_eq!(classify_function(Language::C, "__libc_start_main", None), FunctionClass::Runtime);
        assert_eq!(classify_function(Language::C, "helper", None), FunctionClass::User);
        assert_eq!(
            classify_function(Language::Rust, "hello::main", None),
            FunctionClass::Entry
        );
        assert_eq!(
            classify_function(Language::Rust, "core::fmt::write", None),
            FunctionClass::Runtime
        );
        assert_eq!(
            classify_function(Language::Go, "main.main", None),
            FunctionClass::Entry
        );
        assert_eq!(
            classify_function(Language::Go, "fmt.Fprintln", None),
            FunctionClass::Runtime
        );
        assert_eq!(
            classify_function(Language::Go, "example.com/app.helper", None),
            FunctionClass::User
        );
    }
}
