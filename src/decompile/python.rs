//! Python reconstruction: `.pyc` bytecode skeletons and frozen-binary stubs.
//!
//! For `.pyc` inputs a small, bounded marshal reader recovers the code-object
//! tree (function names, arguments, names and constants) and renders a valid
//! Python module skeleton. For frozen executables (PyInstaller/Nuitka/embedded
//! CPython) the emitter preserves recovered strings, runtime details and a
//! `main()` entry point.

use std::collections::HashSet;

use crate::binary::{BinaryImage, PycInfo};
use crate::detect::CompilerInfo;

/// Emit reconstructed Python source for a bytecode or frozen binary.
#[must_use]
pub fn emit_python(
    image: &BinaryImage,
    compiler: Option<&CompilerInfo>,
    entry_name: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("#!/usr/bin/env python3\n");
    out.push_str("# Reconstructed by nocs - best-effort decompilation of Python bytecode.\n");
    out.push_str(&format!(
        "# Source: {} | container: {} | language: Python\n",
        file_label(image),
        image.format.name()
    ));
    if let Some(info) = compiler {
        out.push_str(&format!("# Runtime/toolchain: {}\n", info.summary()));
    }
    out.push('\n');

    if let Some(pyc) = image.pyc_info {
        emit_pyc(&mut out, image, pyc);
    } else {
        emit_frozen(&mut out, image, compiler, entry_name);
    }
    out
}

fn file_label(image: &BinaryImage) -> String {
    image
        .path
        .file_name()
        .map_or_else(|| image.path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

fn emit_pyc(out: &mut String, image: &BinaryImage, pyc: PycInfo) {
    let version = pyc.version.unwrap_or("unknown");
    let header_len = if pyc.version == Some("3.6") { 12 } else { 16 };
    out.push_str(&format!("# CPython bytecode version: {version}\n"));
    out.push_str(&format!(
        "# Magic: {:02x} {:02x} {:02x} {:02x} | PEP 552 flags: {}\n\n",
        pyc.magic[0], pyc.magic[1], pyc.magic[2], pyc.magic[3], pyc.flags
    ));

    let raw = image.raw_data();
    let body = raw.get(header_len..).unwrap_or(&[]);
    let layout = if matches!(version, "3.11" | "3.12" | "3.13" | "3.14") {
        Layout::V311Plus
    } else if matches!(version, "3.8" | "3.9" | "3.10") {
        Layout::V38To310
    } else {
        Layout::V36To37
    };
    let mut reader = MarshalReader::new(body, layout);
    match reader.read_value(0) {
        Some(PyValue::Code(module)) => {
            emit_module(out, &module);
            return;
        }
        _ => {
            out.push_str(
                "# Note: the marshalled code object could not be fully decoded; \
                 emitting recovered metadata instead.\n\n",
            );
            emit_recovered_strings(out, image, 64);
            out.push_str(
                "\ndef main():\n    \"\"\"Entry point placeholder for reconstructed bytecode.\"\"\"\n    return 0\n\n\nif __name__ == \"__main__\":\n    main()\n",
            );
        }
    }
}

fn emit_module(out: &mut String, module: &CodeInfo) {
    if let Some(doc) = &module.docstring {
        out.push_str(&py_string_literal(doc));
        out.push_str("\n\n");
    }
    if !module.string_consts.is_empty() {
        out.push_str("# Recovered module constants:\n");
        out.push_str("RECOVERED_CONSTANTS = (\n");
        for text in &module.string_consts {
            out.push_str("    ");
            out.push_str(&py_string_literal(text));
            out.push_str(",\n");
        }
        out.push_str(")\n\n");
    }
    if !module.names.is_empty() {
        out.push_str(&format!(
            "# Global names referenced: {}\n\n",
            module.names.join(", ")
        ));
    }

    for child in &module.children {
        emit_function(out, child, 0);
        out.push('\n');
    }

    if module.children.is_empty() {
        out.push_str(
            "def main():\n    \"\"\"Reconstructed module entry point.\"\"\"\n    return 0\n\n",
        );
    }
    if module.children.is_empty() || module.children.iter().any(|child| child.name == "main") {
        out.push_str("if __name__ == \"__main__\":\n    main()\n");
    }
}

fn emit_function(out: &mut String, code: &CodeInfo, indent: usize) {
    let pad = "    ".repeat(indent);
    let name = py_ident(&code.name);
    let mut params = Vec::new();
    for index in 0..code.argcount as usize {
        if let Some(name) = code.params.get(index) {
            let ident = py_ident(name);
            if !params.contains(&ident) {
                params.push(ident);
            }
        } else {
            params.push(format!("arg{index}"));
        }
    }
    out.push_str(&format!("{pad}def {name}({}) -> None:\n", params.join(", ")));
    let inner = "    ".repeat(indent + 1);
    if let Some(doc) = &code.docstring {
        out.push_str(&format!("{inner}{}\n", py_string_literal(doc)));
    }
    if !code.string_consts.is_empty() {
        out.push_str(&format!(
            "{inner}# string constants: {}\n",
            code.string_consts.len()
        ));
        for text in code.string_consts.iter().take(8) {
            out.push_str(&format!("{inner}#   {}\n", comment_safe(text)));
        }
    }
    if !code.names.is_empty() {
        out.push_str(&format!(
            "{inner}# names: {}\n",
            code.names.iter().take(12).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    for child in &code.children {
        emit_function(out, child, indent + 1);
        out.push('\n');
    }
    out.push_str(&format!("{inner}return None\n"));
}

fn comment_safe(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(120)
        .collect()
}

fn emit_frozen(
    out: &mut String,
    image: &BinaryImage,
    compiler: Option<&CompilerInfo>,
    entry_name: Option<&str>,
) {
    let pyinstaller = image.contains_string("PyInstaller")
        || image.contains_string("PYZ-00.pyz")
        || image.contains_string("_MEIPASS")
        || image.contains_string("pyi-runtime-tmpdir");
    let nuitka = image.contains_string("Nuitka") || image.contains_string("__nuitka");
    if pyinstaller {
        out.push_str(
            "# Frozen application: PyInstaller-style bootloader with an embedded Python archive.\n",
        );
    } else if nuitka {
        out.push_str("# Frozen application: Nuitka-compiled Python program.\n");
    } else {
        out.push_str("# Frozen/embedded CPython application detected.\n");
    }
    if let Some(info) = compiler {
        out.push_str(&format!("# Compiler fingerprint: {}\n", info.summary()));
    }
    if let Some(name) = entry_name {
        out.push_str(&format!("# Recovered entry symbol: {name}\n"));
    }
    let modules = recovered_module_paths(image);
    if !modules.is_empty() {
        out.push_str("# Python source paths embedded in the binary:\n");
        for module in &modules {
            out.push_str(&format!("#   {}\n", comment_safe(module)));
        }
    }
    out.push_str("\nimport sys\n\n");

    emit_recovered_strings(out, image, 64);

    out.push_str(
        "\ndef main() -> int:\n    \"\"\"Entry point reconstructed from the frozen Python application.\"\"\"\n    # Embedded modules live in a compressed archive; this skeleton preserves\n    # recovered strings, module paths and metadata for manual reconstruction.\n    return 0\n\n\nif __name__ == \"__main__\":\n    sys.exit(main())\n",
    );
}

fn recovered_module_paths(image: &BinaryImage) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in &image.strings {
        let text = item.text.trim();
        let looks_like_path = (text.ends_with(".py") || text.contains(".py,") || text.contains("site-packages"))
            && text.len() <= 200
            && text
                .chars()
                .all(|c| (0x20..=0x7e).contains(&(c as u32)) || c == '\t');
        if looks_like_path && seen.insert(text.to_owned()) {
            out.push(text.to_owned());
            if out.len() >= 32 {
                break;
            }
        }
    }
    out
}

fn emit_recovered_strings(out: &mut String, image: &BinaryImage, limit: usize) {
    let strings = select_recovered_strings(image, limit);
    if strings.is_empty() {
        return;
    }
    out.push_str("# String literals recovered from the binary.\n");
    out.push_str("RECOVERED_STRINGS = (\n");
    for text in &strings {
        out.push_str("    ");
        out.push_str(&py_string_literal(text));
        out.push_str(",\n");
    }
    out.push_str(")\n");
}

fn select_recovered_strings(image: &BinaryImage, limit: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut candidates: Vec<(i32, usize, String)> = Vec::new();
    for (index, item) in image.strings.iter().enumerate() {
        if candidates.len() > 5000 {
            break;
        }
        let text = item.text.as_str();
        if text.len() < 3 || text.len() > 160 {
            continue;
        }
        if !text
            .chars()
            .all(|c| (0x20..=0x7e).contains(&(c as u32)) || c == '\t')
        {
            continue;
        }
        if text.starts_with('.') && !text.contains(' ') && !text.contains(".py") {
            continue;
        }
        if !seen.insert(text.to_owned()) {
            continue;
        }
        let mut score = 0i32;
        for marker in [
            "PyInstaller",
            "PYZ",
            "_MEIPASS",
            "pyi",
            "Nuitka",
            "NUITKA",
            "python",
            "Python",
            "site-packages",
            "pkg_resources",
            "importlib",
            ".pyc",
            ".py",
        ] {
            if text.contains(marker) {
                score += 50;
                break;
            }
        }
        if text.contains(' ') {
            score += 10;
        }
        if text.len() <= 80 {
            score += 2;
        }
        candidates.push((score, index, text.to_owned()));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.truncate(limit);
    candidates.sort_by_key(|(_, index, _)| *index);
    candidates.into_iter().map(|(_, _, text)| text).collect()
}

fn py_string_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (0x20..=0x7e).contains(&(c as u32)) => out.push(c),
            c if (c as u32) <= 0xff => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push_str(&format!("\\u{:04x}", c as u32)),
        }
    }
    out.push('"');
    out
}

fn py_ident(name: &str) -> String {
    let mut out = String::new();
    for (index, ch) in name.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if index == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("_fn");
    }
    const KEYWORDS: &[&str] = &[
        "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
        "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
        "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
        "try", "while", "with", "yield",
    ];
    if KEYWORDS.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

// --- Minimal, bounded Python marshal reader ---------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    V36To37,
    V38To310,
    V311Plus,
}

#[derive(Debug, Clone)]
struct CodeInfo {
    name: String,
    argcount: u32,
    params: Vec<String>,
    names: Vec<String>,
    docstring: Option<String>,
    string_consts: Vec<String>,
    children: Vec<CodeInfo>,
}

#[derive(Debug, Clone)]
enum PyValue {
    Null,
    Bool,
    Int,
    Str(String),
    Bytes,
    Tuple(Vec<PyValue>),
    Code(Box<CodeInfo>),
    Other,
}

impl PyValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }

    fn as_string_vec(&self) -> Vec<String> {
        match self {
            Self::Tuple(items) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    }
}

struct MarshalReader<'a> {
    data: &'a [u8],
    pos: usize,
    layout: Layout,
    refs: Vec<PyValue>,
}

impl<'a> MarshalReader<'a> {
    fn new(data: &'a [u8], layout: Layout) -> Self {
        Self {
            data,
            pos: 0,
            layout,
            refs: Vec::new(),
        }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn read_exact(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let bytes = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    fn read_i32(&mut self) -> Option<i32> {
        let bytes = self.read_exact(4)?;
        Some(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_i64(&mut self) -> Option<i64> {
        let bytes = self.read_exact(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Some(i64::from_le_bytes(array))
    }

    fn read_count(&mut self) -> Option<usize> {
        let raw = self.read_i32()?;
        if raw < 0 || raw > 2_000_000 {
            return None;
        }
        usize::try_from(raw).ok()
    }

    fn read_value(&mut self, depth: usize) -> Option<PyValue> {
        if depth > 48 || self.refs.len() > 200_000 {
            return None;
        }
        let code = self.read_u8()?;
        let flagged = code & 0x80 != 0;
        let kind = code & 0x7f;
        if kind == b'r' {
            let index = i32::try_from(self.read_i32()?).ok()?;
            let index = usize::try_from(index).ok()?;
            return self.refs.get(index).cloned();
        }
        let slot = if flagged {
            let slot = self.refs.len();
            self.refs.push(PyValue::Other);
            Some(slot)
        } else {
            None
        };
        let value = self.read_value_body(kind, depth)?;
        if let Some(slot) = slot {
            self.refs[slot] = value.clone();
        }
        Some(value)
    }

    fn read_value_body(&mut self, kind: u8, depth: usize) -> Option<PyValue> {
        Some(match kind {
            b'0' => PyValue::Null,
            b'N' | b'S' | b'.' => PyValue::Other,
            b'F' | b'T' => PyValue::Bool,
            b'i' => {
                self.read_i32()?;
                PyValue::Int
            }
            b'I' => {
                self.read_i64()?;
                PyValue::Int
            }
            b'f' => {
                let len = usize::from(self.read_u8()?);
                self.read_exact(len)?;
                PyValue::Other
            }
            b'g' => {
                self.read_exact(8)?;
                PyValue::Other
            }
            b'x' => {
                let len = usize::from(self.read_u8()?);
                self.read_exact(len)?;
                PyValue::Other
            }
            b'y' => {
                self.read_exact(16)?;
                PyValue::Other
            }
            b'l' => {
                let count = self.read_i32()?;
                let digits = count.unsigned_abs();
                if digits > 1000 {
                    return None;
                }
                for _ in 0..digits {
                    self.read_exact(2)?;
                }
                PyValue::Int
            }
            b's' | b't' => {
                let len = self.read_count()?;
                self.read_exact(len)?;
                PyValue::Bytes
            }
            b'u' | b'a' | b'A' => {
                let len = self.read_count()?;
                let bytes = self.read_exact(len)?;
                PyValue::Str(String::from_utf8_lossy(bytes).into_owned())
            }
            b'z' | b'Z' => {
                let len = usize::from(self.read_u8()?);
                let bytes = self.read_exact(len)?;
                PyValue::Str(String::from_utf8_lossy(bytes).into_owned())
            }
            b'(' => {
                let count = self.read_count()?;
                PyValue::Tuple(self.read_items(count, depth)?)
            }
            b')' => {
                let count = usize::from(self.read_u8()?);
                PyValue::Tuple(self.read_items(count, depth)?)
            }
            b'[' => {
                let count = self.read_count()?;
                let items = self.read_items(count, depth)?;
                let _ = items;
                PyValue::Other
            }
            b'{' => {
                loop {
                    let key = self.read_value(depth + 1)?;
                    if matches!(key, PyValue::Null) {
                        break;
                    }
                    let _value = self.read_value(depth + 1)?;
                }
                PyValue::Other
            }
            b'<' | b'>' => {
                let count = self.read_count()?;
                let _ = self.read_items(count, depth)?;
                PyValue::Other
            }
            b'c' => PyValue::Code(Box::new(self.read_code(depth + 1)?)),
            _ => return None,
        })
    }

    fn read_items(&mut self, count: usize, depth: usize) -> Option<Vec<PyValue>> {
        if depth > 48 {
            return None;
        }
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            items.push(self.read_value(depth + 1)?);
        }
        Some(items)
    }

    fn read_code(&mut self, depth: usize) -> Option<CodeInfo> {
        let argcount = self.read_i32()?;
        if argcount < 0 || argcount > 4096 {
            return None;
        }
        let (consts, names_val, varnames_val, name_val) = match self.layout {
            Layout::V311Plus => {
                let _posonly = self.read_i32()?;
                let _kwonly = self.read_i32()?;
                let _stacksize = self.read_i32()?;
                let _flags = self.read_i32()?;
                let _code = self.read_value(depth)?;
                let consts = self.read_value(depth)?;
                let names = self.read_value(depth)?;
                let localsplusnames = self.read_value(depth)?;
                let _localspluskinds = self.read_value(depth)?;
                let _filename = self.read_value(depth)?;
                let name_val = self.read_value(depth)?;
                let _qualname = self.read_value(depth)?;
                let _firstlineno = self.read_i32()?;
                let _linetable = self.read_value(depth)?;
                let _exceptiontable = self.read_value(depth)?;
                (consts, names, localsplusnames, name_val)
            }
            Layout::V38To310 => {
                let _posonly = self.read_i32()?;
                let _kwonly = self.read_i32()?;
                let _nlocals = self.read_i32()?;
                let _stacksize = self.read_i32()?;
                let _flags = self.read_i32()?;
                let _code = self.read_value(depth)?;
                let consts = self.read_value(depth)?;
                let names = self.read_value(depth)?;
                let varnames = self.read_value(depth)?;
                let _freevars = self.read_value(depth)?;
                let _cellvars = self.read_value(depth)?;
                let _filename = self.read_value(depth)?;
                let name_val = self.read_value(depth)?;
                let _firstlineno = self.read_i32()?;
                let _lnotab = self.read_value(depth)?;
                (consts, names, varnames, name_val)
            }
            Layout::V36To37 => {
                let _kwonly = self.read_i32()?;
                let _nlocals = self.read_i32()?;
                let _stacksize = self.read_i32()?;
                let _flags = self.read_i32()?;
                let _code = self.read_value(depth)?;
                let consts = self.read_value(depth)?;
                let names = self.read_value(depth)?;
                let varnames = self.read_value(depth)?;
                let _freevars = self.read_value(depth)?;
                let _cellvars = self.read_value(depth)?;
                let _filename = self.read_value(depth)?;
                let name_val = self.read_value(depth)?;
                let _firstlineno = self.read_i32()?;
                let _lnotab = self.read_value(depth)?;
                (consts, names, varnames, name_val)
            }
        };

        let mut docstring = None;
        let mut string_consts = Vec::new();
        let mut children = Vec::new();
        if let PyValue::Tuple(items) = consts {
            for (index, item) in items.into_iter().enumerate() {
                match item {
                    PyValue::Str(text) => {
                        if index == 0 && docstring.is_none() {
                            docstring = Some(text);
                        } else {
                            string_consts.push(text);
                        }
                    }
                    PyValue::Code(child) => children.push(*child),
                    _ => {}
                }
            }
        }

        let params = varnames_val.as_string_vec();
        let names = names_val.as_string_vec();
        let name = name_val
            .as_str()
            .map_or_else(|| "<code>".to_owned(), str::to_owned);
        Some(CodeInfo {
            name,
            argcount: argcount as u32,
            params,
            names,
            docstring,
            string_consts,
            children,
        })
    }
}

