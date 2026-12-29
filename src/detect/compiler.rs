//! Compiler and toolchain fingerprinting.

use std::fmt;

use crate::binary::BinaryImage;
use crate::detect::Language;

/// Recovered compiler or packaging toolchain information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerInfo {
    /// Tool name, e.g. `GCC`, `Clang`, `MSVC`, `rustc`, `Go`, `PyInstaller`.
    pub name: String,
    /// Version string, when known.
    pub version: Option<String>,
    /// Extra context, e.g. `MinGW-w64` or `Visual Studio 2022 17.8`.
    pub details: Option<String>,
    /// Where the fingerprint came from.
    pub source: &'static str,
}

impl CompilerInfo {
    fn new(name: &str, version: Option<String>, details: Option<String>, source: &'static str) -> Self {
        Self {
            name: name.to_owned(),
            version,
            details,
            source,
        }
    }

    /// A single-line summary such as `GCC 13.2.0 (MinGW-w64)`.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = self.name.clone();
        if let Some(version) = &self.version {
            out.push(' ');
            out.push_str(version);
        }
        if let Some(details) = &self.details {
            out.push_str(" (");
            out.push_str(details);
            out.push(')');
        }
        out
    }
}

impl fmt::Display for CompilerInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

/// Detect the compiler/toolchain for the given language.
#[must_use]
pub fn detect_compiler(image: &BinaryImage, language: Language) -> Option<CompilerInfo> {
    match language {
        Language::Rust => rust_detect(image),
        Language::Go => detect_go(image),
        Language::Python => detect_python(image),
        Language::C | Language::Cpp => detect_native(image),
    }
}

fn comment_entries(image: &BinaryImage) -> Vec<String> {
    let mut entries = Vec::new();
    for section in &image.sections {
        if section.name == ".comment" {
            for chunk in section.data.split(|&byte| byte == 0) {
                if let Ok(text) = std::str::from_utf8(chunk) {
                    let text = text.trim();
                    if !text.is_empty() {
                        entries.push(text.to_owned());
                    }
                }
            }
        }
    }
    entries
}

fn token_after(text: &str, marker: &str) -> Option<String> {
    let index = text.find(marker)?;
    let rest = &text[index + marker.len()..];
    let token: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        .collect();
    if token.is_empty() { None } else { Some(token) }
}

fn version_token(text: &str) -> Option<String> {
    for raw in text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';')) {
        let token = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        if !token.starts_with(|c: char| c.is_ascii_digit()) || !token.contains('.') {
            continue;
        }
        if token
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.')
            && !token.starts_with('.')
            && !token.ends_with('.')
            && token.matches('.').count() >= 1
            && token.len() <= 24
        {
            return Some(token.to_owned());
        }
    }
    None
}

fn native_keyword_details(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let checks: &[(&str, &str)] = &[
        ("mingw", "MinGW-w64"),
        ("msys2", "MSYS2"),
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("fedora", "Fedora"),
        ("red hat", "Red Hat"),
        ("alpine", "Alpine"),
        ("android", "Android"),
        ("apple", "Apple"),
        ("freebsd", "FreeBSD"),
        ("suse", "SUSE"),
        ("arch", "Arch"),
        ("raspbian", "Raspbian"),
    ];
    checks
        .iter()
        .find(|(needle, _)| lower.contains(needle))
        .map(|(_, label)| (*label).to_owned())
}

fn detect_native(image: &BinaryImage) -> Option<CompilerInfo> {
    let entries = comment_entries(image);
    let from_strings = image.strings.iter().any(|s| {
        s.text.contains("clang version ") || s.text.contains("GCC: (")
    });

    if let Some(text) = entries
        .iter()
        .find(|text| text.contains("clang version "))
        .map(String::as_str)
    {
        let version = token_after(text, "clang version ");
        return Some(CompilerInfo::new(
            "Clang",
            version,
            native_keyword_details(text),
            ".comment",
        ));
    }
    if let Some(text) = entries
        .iter()
        .find(|text| text.trim_start().starts_with("GCC:"))
        .map(String::as_str)
    {
        let version = text
            .find(')')
            .map(|close| &text[close + 1..])
            .and_then(version_token)
            .or_else(|| version_token(text));
        let details = native_keyword_details(text);
        return Some(CompilerInfo::new("GCC", version, details, ".comment"));
    }
    if let Some(rich) = &image.rich_header {
        if let Some(build) = rich.max_build() {
            return Some(msvc_from_build(build));
        }
    }
    if from_strings {
        if let Some(s) = image.find_string("clang version ") {
            let version = token_after(s, "clang version ");
            return Some(CompilerInfo::new(
                "Clang",
                version,
                native_keyword_details(s),
                "strings",
            ));
        }
        if let Some(s) = image.find_string("GCC: (") {
            let version = s
                .find(')')
                .map(|close| &s[close + 1..])
                .and_then(version_token)
                .or_else(|| version_token(s));
            let details = native_keyword_details(s);
            return Some(CompilerInfo::new("GCC", version, details, "strings"));
        }
    }
    None
}

fn msvc_from_build(build: u16) -> CompilerInfo {
    // (minimum build, toolset version, Visual Studio label)
    const TABLE: &[(u16, &str, &str)] = &[
        (28806, "14.20", "Visual Studio 2019 16.0"),
        (29209, "14.21", "Visual Studio 2019 16.1"),
        (29334, "14.22", "Visual Studio 2019 16.2"),
        (29429, "14.23", "Visual Studio 2019 16.3"),
        (29513, "14.24", "Visual Studio 2019 16.4"),
        (29617, "14.25", "Visual Studio 2019 16.5"),
        (29728, "14.26", "Visual Studio 2019 16.6"),
        (29814, "14.27", "Visual Studio 2019 16.7"),
        (29910, "14.28", "Visual Studio 2019 16.8"),
        (30037, "14.29", "Visual Studio 2019 16.9+"),
        (30704, "14.30", "Visual Studio 2022 17.0"),
        (31103, "14.31", "Visual Studio 2022 17.1"),
        (31326, "14.32", "Visual Studio 2022 17.2"),
        (31629, "14.33", "Visual Studio 2022 17.3"),
        (31933, "14.34", "Visual Studio 2022 17.4"),
        (32215, "14.35", "Visual Studio 2022 17.5"),
        (32532, "14.36", "Visual Studio 2022 17.6"),
        (32822, "14.37", "Visual Studio 2022 17.7"),
        (33130, "14.38", "Visual Studio 2022 17.8"),
        (33519, "14.39", "Visual Studio 2022 17.9"),
        (33807, "14.40", "Visual Studio 2022 17.10"),
        (34120, "14.41", "Visual Studio 2022 17.11"),
        (34433, "14.42", "Visual Studio 2022 17.12"),
        (34808, "14.43", "Visual Studio 2022 17.13"),
        (35207, "14.44", "Visual Studio 2022 17.14"),
    ];
    let found = TABLE.iter().rev().find(|(minimum, _, _)| build >= *minimum);
    match found {
        Some((_, toolset, visual_studio)) => CompilerInfo::new(
            "MSVC",
            Some((*toolset).to_owned()),
            Some(format!("{visual_studio}; build {build}")),
            "Rich header",
        ),
        None => CompilerInfo::new(
            "MSVC",
            Some(format!("build {build}")),
            None,
            "Rich header",
        ),
    }
}

fn rust_detect(image: &BinaryImage) -> Option<CompilerInfo> {
    for entry in comment_entries(image) {
        if let Some(version) = token_after(&entry, "rustc version ") {
            return Some(CompilerInfo::new(
                "rustc",
                Some(version.trim_end_matches(')').to_owned()),
                None,
                ".comment",
            ));
        }
    }
    if let Some(text) = image.find_string("rustc version ") {
        let version = token_after(text, "rustc version ");
        let details = rust_commit(image).map(|hash| format!("commit {hash}"));
        return Some(CompilerInfo::new("rustc", version, details, "strings"));
    }
    if let Some(hash) = rust_commit(image) {
        return Some(CompilerInfo::new(
            "rustc",
            None,
            Some(format!("commit {hash}")),
            "strings",
        ));
    }
    if image.has_section(".rustc") {
        return Some(CompilerInfo::new("rustc", None, None, ".rustc section"));
    }
    None
}

fn rust_commit(image: &BinaryImage) -> Option<String> {
    let text = image.find_string("/rustc/")?;
    let rest = text.split("/rustc/").nth(1)?;
    let hash: String = rest
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hash.len() >= 7 {
        Some(hash.chars().take(12).collect())
    } else {
        None
    }
}

fn detect_go(image: &BinaryImage) -> Option<CompilerInfo> {
    if let Some(info) = &image.go_buildinfo {
        let version = info
            .version
            .as_deref()
            .map(|v| v.strip_prefix("go").unwrap_or(v).to_owned());
        let details = match (&info.os_arch, &info.module) {
            (Some(platform), Some(module)) => Some(format!("{platform}, {module}")),
            (Some(platform), None) => Some(platform.clone()),
            (None, Some(module)) => Some(module.clone()),
            (None, None) => None,
        };
        return Some(CompilerInfo::new("Go", version, details, ".go.buildinfo"));
    }
    let version = image
        .strings
        .iter()
        .filter_map(|s| s.text.strip_prefix("go1."))
        .map(|rest| format!("1.{rest}"))
        .next();
    if version.is_some() || image.has_section(".gopclntab") {
        return Some(CompilerInfo::new("Go", version, None, "binary metadata"));
    }
    None
}

fn detect_python(image: &BinaryImage) -> Option<CompilerInfo> {
    if let Some(pyc) = &image.pyc_info {
        return Some(CompilerInfo::new(
            "CPython",
            pyc.version.map(str::to_owned),
            Some("bytecode".to_owned()),
            "pyc header",
        ));
    }
    let has_pyinstaller = image.contains_string("PyInstaller")
        || image.contains_string("pyi-runtime-tmpdir")
        || image.contains_string("_MEIPASS")
        || image.contains_string("PYZ-00.pyz");
    let has_nuitka = image.contains_string("Nuitka")
        || image.contains_string("NUITKA_")
        || image.contains_string("__nuitka");
    let cpython = python_runtime_version(image);
    if has_pyinstaller || has_nuitka {
        let name = if has_pyinstaller { "PyInstaller" } else { "Nuitka" };
        let version = image
            .strings
            .iter()
            .find_map(|s| token_after(&s.text, "PyInstaller: "))
            .or_else(|| {
                image
                    .strings
                    .iter()
                    .find_map(|s| token_after(&s.text, "Nuitka: "))
            });
        let details = cpython.map(|version| format!("CPython {version}"));
        return Some(CompilerInfo::new(name, version, details, "strings"));
    }
    if let Some(version) = cpython {
        return Some(CompilerInfo::new(
            "CPython",
            Some(version),
            Some("embedded interpreter".to_owned()),
            "strings",
        ));
    }
    None
}

fn python_runtime_version(image: &BinaryImage) -> Option<String> {
    let mut found: Option<String> = None;
    for import in &image.imports {
        let lower = import.name.to_ascii_lowercase();
        let library = import.library.to_ascii_lowercase();
        for source in [&lower, &library] {
            if let Some(version) = python_version_from_dll(source) {
                found = Some(version);
            }
        }
    }
    if found.is_some() {
        return found;
    }
    for s in &image.strings {
        let lower = s.text.to_ascii_lowercase();
        if lower.contains("python") || lower.contains("libpython") {
            if let Some(version) = python_version_from_dll(&lower) {
                found = Some(version);
            }
        }
    }
    found
}

fn python_version_from_dll(name: &str) -> Option<String> {
    let start = name.find("python3")? + "python3".len();
    let rest = name[start..].strip_prefix('.').unwrap_or(&name[start..]);
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        Some(format!("3.{digits}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gcc_comments() {
        assert_eq!(version_token("(GNU) 13.2.0").as_deref(), Some("13.2.0"));
        assert_eq!(
            version_token("(Rev2, Built by MSYS2 project) 12.2.0").as_deref(),
            Some("12.2.0")
        );
        assert!(native_keyword_details("GCC: (MinGW-W64 x86_64-ucrt) 14.2.0")
            .unwrap()
            .contains("MinGW"));
    }

    #[test]
    fn maps_msvc_builds() {
        let info = msvc_from_build(33130);
        assert_eq!(info.name, "MSVC");
        assert_eq!(info.version.as_deref(), Some("14.38"));
        assert!(info.details.as_deref().is_some_and(|details| details.contains("build 33130")));
        assert!(info.summary().contains("Visual Studio 2022 17.8"));
    }

    #[test]
    fn python_versions_from_dll_names() {
        assert_eq!(python_version_from_dll("python311.dll").as_deref(), Some("3.11"));
        assert_eq!(python_version_from_dll("libpython3.12.so.1.0").as_deref(), Some("3.12"));
    }
}
