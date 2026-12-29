//! Go source emitter.
//!
//! Recovered functions become package-level functions in `package main`;
//! the entry point becomes `func main()`. Calls to standard-library packages
//! pull in just the imports that are referenced, and memory access through
//! computed pointers adds the `unsafe` import.

use std::collections::{HashMap, HashSet};

use crate::binary::BinaryImage;
use crate::decompile::emit::{
    call_arities, collect_idents, collect_locals, comment_safe, effective_param_count,
    for_each_expr_in_stmt, go_ident, header_lines,
};
use crate::decompile::functions::Resolver;
use crate::decompile::ir::{BinOp, CmpOp, Expr, Function, FunctionClass, Stmt, UnOp};
use crate::detect::{CompilerInfo, Language};

const GO_STDLIB_PACKAGES: &[&str] = &[
    "bufio", "bytes", "cmp", "context", "crypto", "embed", "encoding", "errors", "flag", "fmt",
    "hash", "html", "image", "io", "iter", "log", "maps", "math", "mime", "net", "os", "path",
    "reflect", "regexp", "runtime", "slices", "sort", "strconv", "strings", "sync", "syscall",
    "testing", "time", "unicode", "unsafe",
];

/// Emit a Go source file.
#[must_use]
pub fn emit(
    image: &BinaryImage,
    functions: &[Function],
    resolver: &Resolver,
    compiler: Option<&CompilerInfo>,
    omitted_runtime: usize,
) -> String {
    let arities = call_arities(functions);
    let main_index = functions
        .iter()
        .position(|function| function.class == FunctionClass::Entry)
        .or_else(|| functions.iter().position(|function| function.name == "main.main" || function.name == "main"));

    let data_symbols: HashSet<&str> = resolver.data_symbols.values().map(String::as_str).collect();
    let external_globals: HashSet<String> = referenced_idents(functions)
        .into_iter()
        .filter(|name| data_symbols.contains(name.as_str()))
        .collect();

    let mut packages: HashSet<&'static str> = HashSet::new();
    let mut needs_unsafe = false;
    let mut needs_os = false;
    for (index, function) in functions.iter().enumerate() {
        let is_main = Some(index) == main_index;
        for target in &function.call_targets {
            if let Some(package) = stdlib_package(target) {
                packages.insert(package);
            }
        }
        if function
            .statements
            .iter()
            .any(|statement| matches!(statement, Stmt::Store { .. }))
        {
            needs_unsafe = true;
        }
        for statement in &function.statements {
            for_each_expr_in_stmt(statement, &mut |expr| {
                visit_nested(expr, &mut |inner| {
                    if expr_needs_unsafe(inner) {
                        needs_unsafe = true;
                    }
                    if is_main && matches!(inner, Expr::Arg(0)) {
                        needs_os = true;
                    }
                });
            });
        }
    }
    if needs_os {
        packages.insert("os");
    }
    if needs_unsafe {
        packages.insert("unsafe");
    }

    let mut out = header_lines(image, Language::Go, compiler);
    if omitted_runtime > 0 {
        out.push_str(&format!(
            "// Runtime/boilerplate functions omitted: {omitted_runtime}\n"
        ));
    }
    out.push_str("\npackage main\n\n");

    // Assign unique package-level function names and remember the mapping so
    // call sites stay in sync (the entry point is always emitted as `main`).
    let mut function_output_names: Vec<String> = Vec::with_capacity(functions.len());
    let mut function_names: HashMap<String, String> = HashMap::new();
    let mut used_function_names: HashSet<String> = HashSet::new();
    for (index, function) in functions.iter().enumerate() {
        let is_main = Some(index) == main_index;
        let base = if is_main {
            "main".to_owned()
        } else {
            go_ident(&function.name)
        };
        let mut candidate = base.clone();
        if used_function_names.contains(&candidate) {
            let mut suffix = 2usize;
            loop {
                let next = format!("{base}_{suffix}");
                if !used_function_names.contains(&next) {
                    candidate = next;
                    break;
                }
                suffix += 1;
            }
        }
        used_function_names.insert(candidate.clone());
        function_names
            .entry(function.name.clone())
            .or_insert_with(|| candidate.clone());
        function_output_names.push(candidate);
    }

    let mut imports: Vec<&str> = packages.into_iter().collect();
    imports.sort_unstable();
    if imports.len() == 1 {
        out.push_str(&format!("import \"{}\"\n\n", imports[0]));
    } else if imports.len() > 1 {
        out.push_str("import (\n");
        for package in &imports {
            out.push_str(&format!("    \"{package}\"\n"));
        }
        out.push_str(")\n\n");
    }

    let mut emitted_globals: Vec<String> = Vec::new();
    let mut global_names: Vec<String> = external_globals.iter().cloned().collect();
    global_names.sort();
    for name in &global_names {
        let ident = go_ident(name);
        if emitted_globals.contains(&ident) {
            continue;
        }
        out.push_str(&format!("var {ident} int64\n"));
        emitted_globals.push(ident);
    }
    if !emitted_globals.is_empty() {
        out.push('\n');
    }

    for (index, function) in functions.iter().enumerate() {
        let is_main = Some(index) == main_index;
        let defined_labels: HashSet<String> = function
            .statements
            .iter()
            .filter_map(|statement| match statement {
                Stmt::Label(label) => Some(label.clone()),
                _ => None,
            })
            .collect();
        let used_labels: HashSet<String> = function
            .statements
            .iter()
            .filter_map(|statement| match statement {
                Stmt::Goto(target) | Stmt::IfGoto { target, .. } => Some(target.clone()),
                _ => None,
            })
            .collect();
        let renderer = GoEmitter {
            is_main,
            returns_value: function.returns_value,
            defined_labels: &defined_labels,
            used_labels: &used_labels,
            function_names: &function_names,
        };
        if is_main {
            out.push_str("func main() {\n");
        } else {
            let name = &function_output_names[index];
            if function.name != *name {
                out.push_str(&format!("// Recovered from: {}\n", comment_safe(&function.name)));
            }
            let count = effective_param_count(function, &arities, false);
            let params: Vec<String> = (0..count)
                .map(|param| format!("arg{param} int64"))
                .collect();
            let returns = if function.returns_value { " int64" } else { "" };
            out.push_str(&format!("func {name}({}){returns} {{\n", params.join(", ")));
        }
        let param_count = if is_main {
            0
        } else {
            effective_param_count(function, &arities, false)
        };
        let locals = collect_locals(function, param_count, is_main, &external_globals);
        for local in &locals {
            out.push_str(&format!("    var {} int64\n", go_ident(local)));
        }
        if !locals.is_empty() {
            out.push('\n');
        }
        for note in &function.notes {
            out.push_str(&format!("    // note: {}\n", comment_safe(note)));
        }
        for statement in &function.statements {
            renderer.render_stmt(statement, &mut out);
        }
        out.push_str("}\n\n");
    }

    if main_index.is_none() {
        // A Go executable must have a `main` function even when stripping
        // removed every recovered entry-point symbol.
        out.push_str(
            "func main() {\n    // No entry point was recovered; add the application entry here.\n}\n\n",
        );
    }

    out
}

fn visit_nested(expr: &Expr, visit: &mut dyn FnMut(&Expr)) {
    visit(expr);
    match expr {
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            visit_nested(lhs, visit);
            visit_nested(rhs, visit);
        }
        Expr::Unary { expr, .. } | Expr::Deref(expr) | Expr::AddrOf(expr) => {
            visit_nested(expr, visit);
        }
        Expr::Call { args, .. } => {
            for arg in args {
                visit_nested(arg, visit);
            }
        }
        Expr::Const(_)
        | Expr::Float(_)
        | Expr::Ident(_)
        | Expr::Arg(_)
        | Expr::Str(_)
        | Expr::Addr { .. }
        | Expr::Unknown(_) => {}
    }
}

fn expr_needs_unsafe(expr: &Expr) -> bool {
    match expr {
        Expr::Deref(_) => true,
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            expr_needs_unsafe(lhs) || expr_needs_unsafe(rhs)
        }
        Expr::Unary { expr, .. } | Expr::AddrOf(expr) => expr_needs_unsafe(expr),
        Expr::Call { args, .. } => args.iter().any(expr_needs_unsafe),
        _ => false,
    }
}

fn stdlib_package(name: &str) -> Option<&'static str> {
    if name.starts_with("main.") {
        return None;
    }
    let (package, rest) = name.split_once('.')?;
    if package.contains('/') || rest.is_empty() {
        return None;
    }
    GO_STDLIB_PACKAGES
        .iter()
        .copied()
        .find(|candidate| *candidate == package && *candidate != "unsafe")
}

fn referenced_idents(functions: &[Function]) -> HashSet<String> {
    let mut set = HashSet::new();
    for function in functions {
        for statement in &function.statements {
            for_each_expr_in_stmt(statement, &mut |expr| {
                let mut idents = Vec::new();
                collect_idents(expr, &mut idents);
                for name in idents {
                    if !name.starts_with("var_")
                        && !name.starts_with("stack_")
                        && !(name.starts_with('t')
                            && name.len() > 1
                            && name[1..].chars().all(|c| c.is_ascii_digit()))
                    {
                        set.insert(name);
                    }
                }
            });
        }
    }
    set
}

struct GoEmitter<'a> {
    is_main: bool,
    returns_value: bool,
    defined_labels: &'a HashSet<String>,
    used_labels: &'a HashSet<String>,
    function_names: &'a HashMap<String, String>,
}

impl GoEmitter<'_> {
    fn expr(&self, expr: &Expr) -> String {
        match expr {
            Expr::Const(value) => go_const(*value),
            Expr::Float(bits) => go_float(*bits),
            Expr::Ident(name) => go_ident(name),
            Expr::Arg(index) => {
                if self.is_main {
                    if *index == 0 {
                        "int64(len(os.Args))".to_owned()
                    } else {
                        "0".to_owned()
                    }
                } else {
                    format!("arg{index}")
                }
            }
            Expr::Str(text) => go_string_literal(text),
            Expr::Addr { address, name } => match name {
                Some(name) => go_ident(name),
                None => format!("0x{address:x}"),
            },
            Expr::Bin { op, lhs, rhs } => {
                let lhs = self.expr(lhs);
                let rhs = self.expr(rhs);
                match op {
                    BinOp::Shr => format!("(int64(uint64({lhs}) >> {rhs}))"),
                    BinOp::Sar => format!("({lhs} >> {rhs})"),
                    _ => format!("({lhs} {} {rhs})", go_bin_symbol(*op)),
                }
            }
            Expr::Unary { op, expr } => {
                let inner = self.expr(expr);
                match op {
                    UnOp::Neg => format!("(-({inner}))"),
                    UnOp::BitNot => format!("(^({inner}))"),
                    UnOp::Not => {
                        format!("func() int64 {{ if ({inner}) == 0 {{ return 1 }}; return 0 }}()")
                    }
                }
            }
            Expr::Deref(expr) => {
                format!("*(*int64)(unsafe.Pointer(uintptr({})))", self.expr(expr))
            }
            Expr::AddrOf(expr) => format!("&({})", self.expr(expr)),
            Expr::Call { name, args } => {
                let rendered: Vec<String> = args.iter().map(|arg| self.expr(arg)).collect();
                let callee = self
                    .function_names
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| go_call_name(name));
                format!("{callee}({})", rendered.join(", "))
            }
            Expr::Cmp { op, lhs, rhs } => {
                let lhs = self.expr(lhs);
                let rhs = self.expr(rhs);
                match op {
                    CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge => format!(
                        "(uint64({lhs}) {} uint64({rhs}))",
                        go_cmp_symbol(*op)
                    ),
                    _ => format!("({lhs} {} {rhs})", go_cmp_symbol(*op)),
                }
            }
            Expr::Unknown(text) => format!("0 /* {} */", comment_safe(text)),
        }
    }

    fn condition(&self, expr: &Expr) -> String {
        match expr {
            Expr::Cmp { .. } => self.expr(expr),
            Expr::Unknown(text) => format!("false /* {} */", comment_safe(text)),
            Expr::Const(value) => {
                if *value == 0 { "false".to_owned() } else { "true".to_owned() }
            }
            other => format!("({}) != 0", self.expr(other)),
        }
    }

    fn render_stmt(&self, statement: &Stmt, out: &mut String) {
        match statement {
            Stmt::Label(label) => {
                if self.used_labels.contains(label) {
                    // Go requires a label to be referenced and followed by a
                    // statement, even when it sits at the end of a block.
                    out.push_str(&format!("{label}:\n    _ = 0\n"));
                } else {
                    out.push_str(&format!("    // label {label} (not referenced)\n"));
                }
            }
            Stmt::Assign { dst, value } => {
                out.push_str(&format!("    {} = {}\n", go_ident(dst), self.expr(value)));
            }
            Stmt::Store { address, value } => {
                out.push_str(&format!(
                    "    *(*int64)(unsafe.Pointer(uintptr({}))) = {}\n",
                    self.expr(address),
                    self.expr(value)
                ));
            }
            Stmt::Eval(expr) => out.push_str(&format!("    {}\n", self.expr(expr))),
            Stmt::IfGoto { cond, target } => {
                if self.defined_labels.contains(target) {
                    out.push_str(&format!(
                        "    if {} {{\n        goto {target}\n    }}\n",
                        self.condition(cond)
                    ));
                } else {
                    out.push_str(&format!(
                        "    // if {} goto {target} (label outside function)\n",
                        self.condition(cond)
                    ));
                }
            }
            Stmt::Goto(target) => {
                if self.defined_labels.contains(target) {
                    out.push_str(&format!("    goto {target}\n"));
                } else {
                    out.push_str(&format!("    // goto {target} (label outside function)\n"));
                }
            }
            Stmt::Return(Some(value)) => {
                if self.is_main {
                    if matches!(value, Expr::Const(0)) {
                        out.push_str("    return\n");
                    } else {
                        out.push_str(&format!("    _ = {}\n    return\n", self.expr(value)));
                    }
                } else if self.returns_value {
                    out.push_str(&format!("    return {}\n", self.expr(value)));
                } else {
                    out.push_str(&format!("    _ = {}\n    return\n", self.expr(value)));
                }
            }
            Stmt::Return(None) => {
                if self.is_main {
                    out.push_str("    return\n");
                } else if self.returns_value {
                    out.push_str("    return 0\n");
                } else {
                    out.push_str("    return\n");
                }
            }
            Stmt::Comment(text) => {
                out.push_str(&format!("    // {}\n", comment_safe(text)));
            }
        }
    }
}

fn go_call_name(name: &str) -> String {
    if let Some(package) = stdlib_package(name) {
        let rest = &name[package.len() + 1..];
        if rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return format!("{package}.{rest}");
        }
    }
    if name.starts_with("main.") {
        return go_ident(name);
    }
    go_ident(name)
}

fn go_const(value: i64) -> String {
    if value == i64::MIN {
        "int64(-9223372036854775807 - 1)".to_owned()
    } else {
        format!("{value}")
    }
}

fn go_float(bits: u64) -> String {
    let value = f64::from_bits(bits);
    if value.is_finite() {
        let text = format!("{value:?}");
        if text.contains('.') || text.contains('e') || text.contains('E') {
            text
        } else {
            format!("{text}.0")
        }
    } else {
        format!("0.0 /* non-finite float 0x{bits:016x} */")
    }
}

fn go_string_literal(text: &str) -> String {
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
            c if (c as u32) <= 0xffff => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

fn go_bin_symbol(op: BinOp) -> &'static str {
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

fn go_cmp_symbol(op: CmpOp) -> &'static str {
    match op {
        CmpOp::Eq => "==",
        CmpOp::Ne => "!=",
        CmpOp::Lt | CmpOp::Ult => "<",
        CmpOp::Le | CmpOp::Ule => "<=",
        CmpOp::Gt | CmpOp::Ugt => ">",
        CmpOp::Ge | CmpOp::Uge => ">=",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{Architecture, BinaryFormat};

    #[test]
    fn emits_a_main_function_when_no_entry_was_recovered() {
        let image = BinaryImage {
            path: "synthetic".into(),
            format: BinaryFormat::Elf,
            arch: Architecture::X86_64,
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
        };
        let source = emit(&image, &[], &Resolver::default(), None, 0);
        assert!(source.contains("func main()"), "source:\n{source}");
    }
}
