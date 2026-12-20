//! Rust source emitter.
//!
//! Recovered functions become `unsafe fn`s (the entry point becomes
//! `fn main`), calls to imported C runtime symbols get `extern "C"`
//! declarations with common libc signatures, and control flow without a Rust
//! equivalent is preserved as structured comments.

use std::collections::{HashMap, HashSet};

use crate::binary::BinaryImage;
use crate::decompile::emit::{
    call_arities, collect_idents, collect_locals, comment_safe, effective_param_count,
    for_each_expr_in_stmt, header_lines, rust_ident,
};
use crate::decompile::functions::Resolver;
use crate::decompile::ir::{BinOp, CmpOp, Expr, Function, FunctionClass, Stmt, UnOp};
use crate::detect::{CompilerInfo, Language};

const LIBRARY_SIGNATURES: &[(&str, &str)] = &[
    ("puts", "fn puts(s: *const i8) -> i32;"),
    ("printf", "fn printf(fmt: *const i8, ...) -> i32;"),
    ("fprintf", "fn fprintf(stream: *mut u8, fmt: *const i8, ...) -> i32;"),
    ("sprintf", "fn sprintf(dst: *mut i8, fmt: *const i8, ...) -> i32;"),
    ("snprintf", "fn snprintf(dst: *mut i8, n: usize, fmt: *const i8, ...) -> i32;"),
    ("putchar", "fn putchar(c: i32) -> i32;"),
    ("fputs", "fn fputs(s: *const i8, stream: *mut u8) -> i32;"),
    ("fgets", "fn fgets(buf: *mut i8, n: i32, stream: *mut u8) -> *mut i8;"),
    ("getchar", "fn getchar() -> i32;"),
    ("scanf", "fn scanf(fmt: *const i8, ...) -> i32;"),
    ("malloc", "fn malloc(size: usize) -> *mut u8;"),
    ("calloc", "fn calloc(n: usize, size: usize) -> *mut u8;"),
    ("realloc", "fn realloc(ptr: *mut u8, size: usize) -> *mut u8;"),
    ("free", "fn free(ptr: *mut u8);"),
    ("strlen", "fn strlen(s: *const i8) -> usize;"),
    ("strcmp", "fn strcmp(a: *const i8, b: *const i8) -> i32;"),
    ("strncmp", "fn strncmp(a: *const i8, b: *const i8, n: usize) -> i32;"),
    ("strcpy", "fn strcpy(dst: *mut i8, src: *const i8) -> *mut i8;"),
    ("memcpy", "fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;"),
    ("memmove", "fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;"),
    ("memset", "fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;"),
    ("memcmp", "fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;"),
    ("fopen", "fn fopen(path: *const i8, mode: *const i8) -> *mut u8;"),
    ("fclose", "fn fclose(stream: *mut u8) -> i32;"),
    ("fread", "fn fread(ptr: *mut u8, size: usize, n: usize, stream: *mut u8) -> usize;"),
    ("fwrite", "fn fwrite(ptr: *const u8, size: usize, n: usize, stream: *mut u8) -> usize;"),
    ("exit", "fn exit(code: i32) -> !;"),
    ("abort", "fn abort() -> !;"),
    ("atoi", "fn atoi(s: *const i8) -> i32;"),
    ("getenv", "fn getenv(name: *const i8) -> *mut i8;"),
    ("system", "fn system(command: *const i8) -> i32;"),
];

const VOID_FUNCTIONS: &[&str] = &["free"];

/// Emit a Rust source file.
#[must_use]
pub fn emit(
    image: &BinaryImage,
    functions: &[Function],
    resolver: &Resolver,
    compiler: Option<&CompilerInfo>,
) -> String {
    let mut out = String::new();
    out.push_str(&header_lines(image, Language::Rust, compiler));
    out.push_str(
        "#![allow(dead_code, unused_variables, unused_mut, unused_parens, non_snake_case, unused_unsafe, unreachable_code, unused_assignments)]\n\n",
    );

    let arities = call_arities(functions);
    let main_index = functions
        .iter()
        .position(|function| function.class == FunctionClass::Entry)
        .or_else(|| functions.iter().position(|function| function.name == "main"));

    let data_symbols: HashSet<&str> = resolver.data_symbols.values().map(String::as_str).collect();
    let referenced = referenced_idents(functions);
    let external_globals: HashSet<String> = referenced
        .into_iter()
        .filter(|name| data_symbols.contains(name.as_str()))
        .collect();

    let emitted_raw_names: HashSet<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    let mut library_decls: Vec<&'static str> = Vec::new();
    let mut library_names: HashSet<String> = HashSet::new();
    let mut foreign_decls: Vec<String> = Vec::new();
    let mut foreign_seen: HashSet<String> = HashSet::new();
    for function in functions {
        for target in &function.call_targets {
            if emitted_raw_names.contains(target.as_str()) {
                continue;
            }
            if let Some((_, signature)) = LIBRARY_SIGNATURES
                .iter()
                .find(|(name, _)| *name == target.as_str())
            {
                if library_names.insert((*target).clone()) {
                    library_decls.push(*signature);
                }
                continue;
            }
            if !foreign_seen.insert(target.clone()) {
                continue;
            }
            let ident = rust_ident(target);
            let arity = arities.get(target).copied().unwrap_or(0).max(1);
            let params: Vec<String> = (0..arity).map(|index| format!("arg{index}: i64")).collect();
            foreign_decls.push(format!(
                "    fn {ident}({}) -> i64;",
                params.join(", ")
            ));
        }
    }
    let mut static_decls: Vec<String> = Vec::new();
    let mut global_names: Vec<String> = external_globals.iter().cloned().collect();
    global_names.sort();
    for name in &global_names {
        static_decls.push(format!("    static mut {}: i64;", rust_ident(name)));
    }

    if !library_decls.is_empty() || !foreign_decls.is_empty() || !static_decls.is_empty() {
        out.push_str("unsafe extern \"C\" {\n");
        for line in &library_decls {
            out.push_str(&format!("    {line}\n"));
        }
        for line in &foreign_decls {
            out.push_str(line);
            out.push('\n');
        }
        for line in &static_decls {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str("}\n\n");
    }

    let mut void_names: HashSet<String> = VOID_FUNCTIONS.iter().map(|s| (*s).to_owned()).collect();
    for function in functions {
        if !function.returns_value {
            void_names.insert(function.name.clone());
        }
    }

    for (index, function) in functions.iter().enumerate() {
        let is_main = Some(index) == main_index;
        let renderer = REmitter {
            is_main,
            returns_value: function.returns_value,
            void_names: &void_names,
        };
        if is_main {
            out.push_str("fn main() {\n");
            out.push_str("    unsafe {\n");
        } else {
            let name = rust_ident(&function.name);
            let count = effective_param_count(function, &arities, false);
            let params: Vec<String> = (0..count)
                .map(|index| format!("mut arg{index}: i64"))
                .collect();
            let returns = if function.returns_value { " -> i64" } else { "" };
            out.push_str(&format!(
                "pub unsafe fn {name}({}){returns} {{\n",
                params.join(", ")
            ));
        }
        let indent = if is_main { "        " } else { "    " };
        let param_count = if is_main {
            0
        } else {
            effective_param_count(function, &arities, false)
        };
        let locals = collect_locals(function, param_count, is_main, &external_globals);
        for local in &locals {
            out.push_str(&format!("{indent}let mut {}: i64 = 0;\n", rust_ident(local)));
        }
        if !locals.is_empty() {
            out.push('\n');
        }
        for note in &function.notes {
            out.push_str(&format!("{indent}// note: {}\n", comment_safe(note)));
        }
        for statement in &function.statements {
            renderer.render_stmt(statement, indent, &mut out);
        }
        if is_main {
            out.push_str("    }\n");
        }
        out.push_str("}\n\n");
    }

    out
}

fn referenced_idents(functions: &[Function]) -> HashSet<String> {
    let mut set = HashSet::new();
    for function in functions {
        for statement in &function.statements {
            for_each_expr_in_stmt(statement, &mut |expr| {
                let mut idents = Vec::new();
                collect_idents(expr, &mut idents);
                for name in idents {
                    if !name.starts_with("var_") && !name.starts_with("stack_") {
                        set.insert(name);
                    }
                }
            });
        }
    }
    set
}

struct REmitter<'a> {
    is_main: bool,
    returns_value: bool,
    void_names: &'a HashSet<String>,
}

impl REmitter<'_> {
    fn expr(&self, expr: &Expr) -> String {
        match expr {
            Expr::Const(value) => rust_const(*value),
            Expr::Float(bits) => rust_float(*bits),
            Expr::Ident(name) => rust_ident(name),
            Expr::Arg(index) => {
                if self.is_main {
                    match index {
                        0 => "(std::env::args().count() as i64)".to_owned(),
                        _ => "0i64".to_owned(),
                    }
                } else {
                    format!("arg{index}")
                }
            }
            Expr::Str(text) => format!("{}.as_ptr() as *const i8", rust_byte_string(text)),
            Expr::Addr { address, name } => match name {
                Some(name) => format!("(&{}) as *const i64", rust_ident(name)),
                None => format!("(0x{address:x}usize) as *const i64"),
            },
            Expr::Bin { op, lhs, rhs } => {
                let lhs = self.expr(lhs);
                let rhs = self.expr(rhs);
                match op {
                    BinOp::Shr => {
                        format!("(((({lhs}) as u64) >> ({rhs})) as i64)")
                    }
                    BinOp::Sar => format!("(({lhs}) >> ({rhs}))"),
                    _ => format!("({lhs} {} {rhs})", bin_symbol(*op)),
                }
            }
            Expr::Unary { op, expr } => {
                let inner = self.expr(expr);
                match op {
                    UnOp::Neg => format!("(-({inner}))"),
                    UnOp::BitNot => format!("(!({inner}))"),
                    UnOp::Not => format!("((({inner}) == 0) as i64)"),
                }
            }
            Expr::Deref(expr) => format!("(*(({}) as *const i64))", self.expr(expr)),
            Expr::AddrOf(expr) => format!("(&({}))", self.expr(expr)),
            Expr::Call { name, args } => {
                let rendered: Vec<String> = args.iter().map(|arg| self.expr(arg)).collect();
                let call = format!("{}({})", rust_ident(name), rendered.join(", "));
                if self.void_names.contains(name) {
                    call
                } else {
                    format!("({call} as i64)")
                }
            }
            Expr::Cmp { op, lhs, rhs } => {
                let lhs = self.expr(lhs);
                let rhs = self.expr(rhs);
                match op {
                    CmpOp::Eq | CmpOp::Ne | CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                        format!("(({lhs}) {} ({rhs}))", cmp_symbol(*op))
                    }
                    CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge => format!(
                        "((({lhs}) as u64) {} (({rhs}) as u64))",
                        cmp_symbol(*op)
                    ),
                }
            }
            Expr::Unknown(text) => format!("0i64 /* {} */", comment_safe(text)),
        }
    }

    fn condition(&self, expr: &Expr) -> String {
        match expr {
            Expr::Cmp { .. } => self.expr(expr),
            Expr::Unknown(text) => format!("false /* {} */", comment_safe(text)),
            Expr::Const(value) => {
                if *value == 0 {
                    "false".to_owned()
                } else {
                    "true".to_owned()
                }
            }
            other => format!("({}) != 0", self.expr(other)),
        }
    }

    fn render_stmt(&self, statement: &Stmt, indent: &str, out: &mut String) {
        match statement {
            Stmt::Label(label) => out.push_str(&format!("{indent}// label {label}:\n")),
            Stmt::Assign { dst, value } => {
                if let Expr::Call { name, .. } = value {
                    if self.void_names.contains(name) {
                        out.push_str(&format!("{indent}{};\n", self.expr(value)));
                        return;
                    }
                }
                out.push_str(&format!(
                    "{indent}{} = {};\n",
                    rust_ident(dst),
                    self.expr(value)
                ));
            }
            Stmt::Store { address, value } => {
                out.push_str(&format!(
                    "{indent}*(({}) as *mut i64) = {};\n",
                    self.expr(address),
                    self.expr(value)
                ));
            }
            Stmt::Eval(expr) => out.push_str(&format!("{indent}{};\n", self.expr(expr))),
            Stmt::IfGoto { cond, target } => {
                out.push_str(&format!(
                    "{indent}if {} {{\n{indent}    /* goto {target} */\n{indent}}}\n",
                    self.condition(cond)
                ));
            }
            Stmt::Goto(target) => out.push_str(&format!("{indent}// goto {target};\n")),
            Stmt::Return(Some(value)) => {
                if self.is_main {
                    if matches!(value, Expr::Const(0)) {
                        out.push_str(&format!("{indent}return;\n"));
                    } else {
                        out.push_str(&format!(
                            "{indent}let _ = {};\n{indent}return;\n",
                            self.expr(value)
                        ));
                    }
                } else if self.returns_value {
                    out.push_str(&format!("{indent}return {};\n", self.expr(value)));
                } else {
                    out.push_str(&format!(
                        "{indent}let _ = {};\n{indent}return;\n",
                        self.expr(value)
                    ));
                }
            }
            Stmt::Return(None) => {
                if self.is_main {
                    out.push_str(&format!("{indent}return;\n"));
                } else if self.returns_value {
                    out.push_str(&format!("{indent}return 0i64;\n"));
                } else {
                    out.push_str(&format!("{indent}return;\n"));
                }
            }
            Stmt::Comment(text) => {
                out.push_str(&format!("{indent}// {}\n", comment_safe(text)));
            }
        }
    }
}

fn rust_const(value: i64) -> String {
    if value == i64::MIN {
        "i64::MIN".to_owned()
    } else if i32::try_from(value).is_ok() {
        format!("{value}i64")
    } else {
        format!("({value}i64)")
    }
}

fn rust_float(bits: u64) -> String {
    let value = f64::from_bits(bits);
    if value.is_finite() {
        format!("{value:?}f64")
    } else {
        format!("f64::from_bits(0x{bits:016x})")
    }
}

fn rust_byte_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 6);
    out.push_str("b\"");
    for &byte in text.as_bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(byte)),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out.push_str("\\0\"");
    out
}

fn bin_symbol(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::And => "&",
        BinOp::Or => "|",
        BinOp::Xor => "^",
        BinOp::Shl => "<<",
        BinOp::Shr | BinOp::Sar => ">>",
    }
}

fn cmp_symbol(op: CmpOp) -> &'static str {
    match op {
        CmpOp::Eq => "==",
        CmpOp::Ne => "!=",
        CmpOp::Lt | CmpOp::Ult => "<",
        CmpOp::Le | CmpOp::Ule => "<=",
        CmpOp::Gt | CmpOp::Ugt => ">",
        CmpOp::Ge | CmpOp::Uge => ">=",
    }
}

#[allow(dead_code)]
fn _unused(_: HashMap<String, usize>) {}
