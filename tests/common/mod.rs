//! Shared fixture builders for integration tests.
//!
//! Fixtures are fully synthetic and hermetic: a tiny ELF64 builder plus
//! hand-assembled x86-64 routines and CPython marshal data. No external
//! compiler or Python installation is needed.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write fixture");
    path
}

pub fn path_arg(path: &Path) -> &str {
    path.to_str().expect("fixture path is valid UTF-8")
}

pub fn run_args(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nocs"))
        .args(args)
        .output()
        .expect("run nocs")
}

pub fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

// --- Synthetic ELF64 builder -------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymKind {
    Func,
    Object,
}

#[derive(Debug, Clone)]
pub struct SymSpec {
    pub name: &'static str,
    pub addr: u64,
    pub size: u64,
    pub kind: SymKind,
}

impl SymSpec {
    pub fn func(name: &'static str, addr: u64, size: u64) -> Self {
        Self {
            name,
            addr,
            size,
            kind: SymKind::Func,
        }
    }

    pub fn object(name: &'static str, addr: u64, size: u64) -> Self {
        Self {
            name,
            addr,
            size,
            kind: SymKind::Object,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SectionSpec {
    pub name: &'static str,
    pub addr: u64,
    pub data: Vec<u8>,
    pub flags: u64,
}

impl SectionSpec {
    pub fn exec(name: &'static str, addr: u64, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name,
            addr,
            data: data.into(),
            flags: 0x6, // SHF_ALLOC | SHF_EXECINSTR
        }
    }

    pub fn rodata(name: &'static str, addr: u64, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name,
            addr,
            data: data.into(),
            flags: 0x2, // SHF_ALLOC
        }
    }

    pub fn writable(name: &'static str, addr: u64, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name,
            addr,
            data: data.into(),
            flags: 0x3, // SHF_ALLOC | SHF_WRITE
        }
    }

    pub fn plain(name: &'static str, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name,
            addr: 0,
            data: data.into(),
            flags: 0,
        }
    }
}

fn align_up(value: usize, align: usize) -> usize {
    let align = align.max(1);
    (value + align - 1) / align * align
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn add_cstr(table: &mut Vec<u8>, text: &str) -> u32 {
    let offset = u32::try_from(table.len()).expect("string table size");
    table.extend_from_slice(text.as_bytes());
    table.push(0);
    offset
}

#[allow(clippy::too_many_arguments)]
fn push_shdr(
    out: &mut Vec<u8>,
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
) {
    push_u32(out, name);
    push_u32(out, sh_type);
    push_u64(out, flags);
    push_u64(out, addr);
    push_u64(out, offset);
    push_u64(out, size);
    push_u32(out, link);
    push_u32(out, info);
    push_u64(out, align);
    push_u64(out, entsize);
}

/// Build a minimal little-endian ELF64 executable for x86-64.
///
/// The output has a section header table, `.symtab`/`.strtab`/`.shstrtab`,
/// and the caller-provided allocated and metadata sections. Program headers
/// are omitted because the analysis pipeline reads sections and symbols.
pub fn build_elf(entry: u64, sections: Vec<SectionSpec>, symbols: Vec<SymSpec>) -> Vec<u8> {
    let user_count = sections.len();
    let symtab_index = 1 + user_count;
    let strtab_index = symtab_index + 1;
    let shstrtab_index = strtab_index + 1;
    let shnum = shstrtab_index + 1;

    // String table for symbols.
    let mut strtab = vec![0u8];
    let mut symbol_name_offsets = Vec::new();
    for symbol in &symbols {
        symbol_name_offsets.push(add_cstr(&mut strtab, symbol.name));
    }

    // Symbol table: null symbol followed by globals.
    let mut symtab = vec![0u8; 24];
    for (symbol, name_offset) in symbols.iter().zip(symbol_name_offsets) {
        push_u32(&mut symtab, name_offset);
        let info = match symbol.kind {
            SymKind::Func => 0x12u8,   // STB_GLOBAL | STT_FUNC
            SymKind::Object => 0x11u8, // STB_GLOBAL | STT_OBJECT
        };
        symtab.push(info);
        symtab.push(0); // st_other
        let section_index = sections
            .iter()
            .position(|section| {
                symbol.addr >= section.addr
                    && symbol.addr
                        < section
                            .addr
                            .saturating_add(section.data.len().max(1) as u64)
            })
            .map_or(0u16, |index| (index + 1) as u16);
        push_u16(&mut symtab, section_index);
        push_u64(&mut symtab, symbol.addr);
        push_u64(&mut symtab, symbol.size);
    }

    // Section header string table and offsets.
    let mut shstrtab = vec![0u8];
    let mut section_name_offsets = Vec::new();
    for section in &sections {
        section_name_offsets.push(add_cstr(&mut shstrtab, section.name));
    }
    let symtab_name = add_cstr(&mut shstrtab, ".symtab");
    let strtab_name = add_cstr(&mut shstrtab, ".strtab");
    let shstrtab_name = add_cstr(&mut shstrtab, ".shstrtab");

    // File body with placeholder ELF header.
    let mut out = vec![0u8; 64];
    let mut section_offsets = Vec::new();
    for section in &sections {
        let offset = align_up(out.len(), 16);
        out.resize(offset, 0);
        out.extend_from_slice(&section.data);
        section_offsets.push(offset);
    }
    let symtab_offset = align_up(out.len(), 8);
    out.resize(symtab_offset, 0);
    out.extend_from_slice(&symtab);
    let strtab_offset = out.len();
    out.extend_from_slice(&strtab);
    let shstrtab_offset = out.len();
    out.extend_from_slice(&shstrtab);

    let shoff = align_up(out.len(), 8);
    out.resize(shoff, 0);

    // Null section header.
    out.extend_from_slice(&[0u8; 64]);
    for (index, section) in sections.iter().enumerate() {
        push_shdr(
            &mut out,
            section_name_offsets[index],
            1, // SHT_PROGBITS
            section.flags,
            section.addr,
            section_offsets[index] as u64,
            section.data.len() as u64,
            0,
            0,
            if section.flags & 0x4 != 0 { 16 } else { 8 },
            0,
        );
    }
    push_shdr(
        &mut out,
        symtab_name,
        2, // SHT_SYMTAB
        0,
        0,
        symtab_offset as u64,
        symtab.len() as u64,
        strtab_index as u32,
        1,
        8,
        24,
    );
    push_shdr(
        &mut out,
        strtab_name,
        3, // SHT_STRTAB
        0,
        0,
        strtab_offset as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    push_shdr(
        &mut out,
        shstrtab_name,
        3, // SHT_STRTAB
        0,
        0,
        shstrtab_offset as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );

    // ELF64 header.
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    header.extend_from_slice(&[0u8; 8]);
    push_u16(&mut header, 2); // ET_EXEC
    push_u16(&mut header, 62); // EM_X86_64
    push_u32(&mut header, 1); // EV_CURRENT
    push_u64(&mut header, entry);
    push_u64(&mut header, 0); // e_phoff
    push_u64(&mut header, shoff as u64);
    push_u32(&mut header, 0); // e_flags
    push_u16(&mut header, 64); // e_ehsize
    push_u16(&mut header, 56); // e_phentsize
    push_u16(&mut header, 0); // e_phnum
    push_u16(&mut header, 64); // e_shentsize
    push_u16(&mut header, shnum as u16);
    push_u16(&mut header, shstrtab_index as u16);
    assert_eq!(header.len(), 64);
    out[..64].copy_from_slice(&header);
    out
}

// --- Language fixtures -------------------------------------------------------

/// C executable: GCC comment, `main`, two helpers, and a rodata string.
pub fn c_elf() -> Vec<u8> {
    let mut text = vec![0x90u8; 0x50];
    let main_code: &[u8] = &[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
        0x48, 0x8d, 0x3d, 0xf1, 0x0f, 0x00, 0x00, // lea rdi, [rip+0xff1] -> 0x402000
        0xe8, 0x1c, 0x00, 0x00, 0x00, // call helper2 at 0x401030
        0x89, 0x45, 0xfc, // mov [rbp-4], eax
        0x8b, 0x7d, 0xfc, // mov edi, [rbp-4]
        0xe8, 0x21, 0x00, 0x00, 0x00, // call helper at 0x401040
        0xc9, // leave
        0xc3, // ret
    ];
    assert_eq!(main_code.len(), 0x21);
    text[..main_code.len()].copy_from_slice(main_code);
    // helper2 at 0x401030: mov eax, 7; ret
    text[0x30..0x36].copy_from_slice(&[0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3]);
    // helper at 0x401040: lea eax, [rdi+1]; ret
    text[0x40..0x44].copy_from_slice(&[0x8d, 0x47, 0x01, 0xc3]);

    build_elf(
        0x401000,
        vec![
            SectionSpec::exec(".text", 0x401000, text),
            SectionSpec::rodata(".rodata", 0x402000, b"Hello from nocs test\0"),
            SectionSpec::plain(".eh_frame", vec![0u8; 8]),
            SectionSpec::plain(".comment", b"GCC: (GNU) 13.2.0\0"),
        ],
        vec![
            SymSpec::func("main", 0x401000, 0x21),
            SymSpec::func("helper2", 0x401030, 6),
            SymSpec::func("helper", 0x401040, 4),
        ],
    )
}

/// C++ executable with Itanium-mangled symbols and a `.gcc_except_table`.
pub fn cpp_elf() -> Vec<u8> {
    let mut text = vec![0x90u8; 0x50];
    // main: call Shape::area; ret
    text[0..6].copy_from_slice(&[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]);
    // Shape::area: mov eax, 42; ret
    text[0x10..0x16].copy_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
    // Shape::Shape(): ret
    text[0x20] = 0xc3;
    // Shape::~Shape(): ret
    text[0x30] = 0xc3;
    // Shape::resize(int): lea eax, [rdi+1]; ret
    text[0x40..0x44].copy_from_slice(&[0x8d, 0x47, 0x01, 0xc3]);

    build_elf(
        0x401000,
        vec![
            SectionSpec::exec(".text", 0x401000, text),
            SectionSpec::rodata(".rodata", 0x402000, b"Shape area computed\0libstdc++.so.6\0"),
            SectionSpec::writable(".data", 0x403000, vec![0u8; 0x40]),
            SectionSpec::plain(".gcc_except_table", vec![0u8; 8]),
            SectionSpec::plain(".comment", b"GCC: (GNU) 13.2.0\0"),
        ],
        vec![
            SymSpec::func("main", 0x401000, 6),
            SymSpec::func("_ZN5Shape4areaEv", 0x401010, 6),
            SymSpec::func("_ZN5ShapeC1Ev", 0x401020, 1),
            SymSpec::func("_ZN5ShapeD1Ev", 0x401030, 1),
            SymSpec::func("_ZN5Shape6resizeEi", 0x401040, 4),
            SymSpec::object("_ZTV5Shape", 0x403000, 0x20),
            SymSpec::object("_ZTI5Shape", 0x403020, 0x10),
        ],
    )
}

/// Rust executable: legacy-mangled symbols, rustc comment, core runtime fn.
pub fn rust_elf() -> Vec<u8> {
    let mut text = vec![0x90u8; 0x50];
    let main_code: &[u8] = &[
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0xbf, 0x05, 0x00, 0x00, 0x00, // mov edi, 5
        0xe8, 0x12, 0x00, 0x00, 0x00, // call helper at 0x401020
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0xc3, // ret
    ];
    assert_eq!(main_code.len(), 0x13);
    text[..main_code.len()].copy_from_slice(main_code);
    // helper at 0x401020: lea eax, [rdi+1]; ret
    text[0x20..0x24].copy_from_slice(&[0x8d, 0x47, 0x01, 0xc3]);
    // core::fmt::write at 0x401040 (runtime, should be skipped)
    text[0x40..0x46].copy_from_slice(&[0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3]);

    build_elf(
        0x401000,
        vec![
            SectionSpec::exec(".text", 0x401000, text),
            SectionSpec::rodata(
                ".rodata",
                0x402000,
                b"/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0db6/library/std/src/panicking.rs\0",
            ),
            SectionSpec::plain(".comment", b"rustc version 1.84.0\0"),
        ],
        vec![
            SymSpec::func("_ZN5hello4main17h0123456789abcdefE", 0x401000, 0x13),
            SymSpec::func("_ZN5hello6helper17hfedcba9876543210E", 0x401020, 4),
            SymSpec::func("_ZN4core3fmt5write17h1234567890abcdefE", 0x401040, 6),
        ],
    )
}

/// Go executable: Go runtime sections/symbols, fmt.Println call, version string.
pub fn go_elf() -> Vec<u8> {
    let mut text = vec![0x90u8; 0x60];
    let main_code: &[u8] = &[
        0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0x00, 0x00, // lea rdi, [rip+0xff9] -> 0x402000
        0xe8, 0x44, 0x00, 0x00, 0x00, // call fmt.Println at 0x401050
        0xe8, 0x0f, 0x00, 0x00, 0x00, // call main.helper at 0x401020
        0xc3, // ret
    ];
    assert_eq!(main_code.len(), 0x12);
    text[..main_code.len()].copy_from_slice(main_code);
    // main.helper at 0x401020: mov eax, 7; ret
    text[0x20..0x26].copy_from_slice(&[0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3]);
    // runtime.main at 0x401040: ret
    text[0x40] = 0xc3;
    // fmt.Println at 0x401050: xor eax, eax; ret
    text[0x50..0x53].copy_from_slice(&[0x31, 0xc0, 0xc3]);

    build_elf(
        0x401000,
        vec![
            SectionSpec::exec(".text", 0x401000, text),
            SectionSpec::rodata(
                ".rodata",
                0x402000,
                b"Hello from Go fixture\0runtime.gopanic\0go1.22.1\0",
            ),
            SectionSpec::plain(".gopclntab", vec![0u8; 32]),
            SectionSpec::plain(".go.buildinfo", b"go1.22.1\0"),
        ],
        vec![
            SymSpec::func("main.main", 0x401000, 0x12),
            SymSpec::func("main.helper", 0x401020, 6),
            SymSpec::func("runtime.main", 0x401040, 1),
            SymSpec::func("fmt.Println", 0x401050, 3),
        ],
    )
}

fn marshal_short_ascii(text: &str) -> Vec<u8> {
    assert!(text.len() <= 255);
    let mut out = vec![b'z', text.len() as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

fn marshal_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = vec![b's'];
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn marshal_tuple(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![b'('];
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn marshal_string_list(items: &[&str]) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = items.iter().map(|item| marshal_short_ascii(item)).collect();
    marshal_tuple(&encoded)
}

fn marshal_code_py38(
    argcount: i32,
    consts: &[Vec<u8>],
    names: &[&str],
    varnames: &[&str],
    filename: &str,
    name: &str,
) -> Vec<u8> {
    let mut out = vec![b'c'];
    out.extend_from_slice(&argcount.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // posonlyargcount
    out.extend_from_slice(&0i32.to_le_bytes()); // kwonlyargcount
    out.extend_from_slice(&argcount.max(0).to_le_bytes()); // nlocals
    out.extend_from_slice(&4i32.to_le_bytes()); // stacksize
    out.extend_from_slice(&0x40i32.to_le_bytes()); // flags
    out.extend_from_slice(&marshal_bytes(&[0x64, 0x00, 0x53])); // LOAD_CONST 0; RETURN_VALUE
    out.extend_from_slice(&marshal_tuple(consts));
    out.extend_from_slice(&marshal_string_list(names));
    out.extend_from_slice(&marshal_string_list(varnames));
    out.extend_from_slice(&marshal_tuple(&[])); // freevars
    out.extend_from_slice(&marshal_tuple(&[])); // cellvars
    out.extend_from_slice(&marshal_short_ascii(filename));
    out.extend_from_slice(&marshal_short_ascii(name));
    out.extend_from_slice(&1i32.to_le_bytes()); // firstlineno
    out.extend_from_slice(&marshal_bytes(&[])); // lnotab
    out
}

/// CPython 3.8 `.pyc`: a module that defines `helper(x)` and `main()`.
pub fn pyc_bytes() -> Vec<u8> {
    let helper = marshal_code_py38(
        1,
        &[
            marshal_short_ascii("Helper function docstring."),
            marshal_short_ascii("HELPER_CONSTANT"),
        ],
        &["print"],
        &["x"],
        "demo.py",
        "helper",
    );
    let main = marshal_code_py38(
        0,
        &[
            marshal_short_ascii("Main function docstring."),
            marshal_short_ascii("MAIN_CONSTANT"),
        ],
        &["helper"],
        &[],
        "demo.py",
        "main",
    );
    let module = marshal_code_py38(
        0,
        &[
            marshal_short_ascii("Module docstring for pyc fixture."),
            marshal_short_ascii("MODULE_CONSTANT"),
            helper,
            main,
        ],
        &["helper", "print"],
        &[],
        "demo.py",
        "demo",
    );

    let mut out = Vec::new();
    out.extend_from_slice(&[0x55, 0x0d, 0x0d, 0x0a]); // Python 3.8 magic
    out.extend_from_slice(&0u32.to_le_bytes()); // PEP 552 flags
    out.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    out.extend_from_slice(&0u32.to_le_bytes()); // source size
    out.extend_from_slice(&module);
    out
}

/// Frozen-Python ELF with PyInstaller markers and a CPython DLL version.
pub fn frozen_python_elf() -> Vec<u8> {
    let mut rodata = Vec::new();
    rodata.extend_from_slice(b"PyInstaller\0");
    rodata.extend_from_slice(b"PYZ-00.pyz\0");
    rodata.extend_from_slice(b"_MEIPASS\0");
    rodata.extend_from_slice(b"pyi-runtime-tmpdir\0");
    rodata.extend_from_slice(b"libpython3.11.so\0");
    rodata.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e\0");
    rodata.extend_from_slice(b"/usr/lib/python3.11/site-packages/app/main.py\0");

    build_elf(
        0x401000,
        vec![
            SectionSpec::exec(".text", 0x401000, vec![0xc3]),
            SectionSpec::rodata(".rodata", 0x402000, rodata),
        ],
        vec![SymSpec::func("main", 0x401000, 1)],
    )
}

/// Executable with no language fingerprint at all (C confidence is only a hint).
pub fn unknown_elf() -> Vec<u8> {
    build_elf(
        0x401000,
        vec![SectionSpec::exec(".text", 0x401000, vec![0xc3])],
        Vec::new(),
    )
}
