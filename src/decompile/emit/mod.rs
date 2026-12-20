//! Source emitters for each reconstructable language.
//!
//! Emitters share call-arity analysis and identifier helpers so recovered
//! functions and their call sites stay consistent across declarations and
//! definitions.

pub mod c;
pub mod cpp;
pub mod go;
pub mod rust;

use std::collections::{HashMap, HashSet};

use crate::binary::BinaryImage;
use crate::decompile::ir::{Expr, Function, Stmt};
use crate::decompile::names::sanitize_identifier;
use crate::detect::{CompilerInfo, Language};

/// Maximum number of arguments inferred for a callee.
pub fn call_arities(functions: &[Function]) -> HashMap<String, usize> {
    let mut arities: HashMap<String, usize> = HashMap::new();
    for function in functions {
        for statement in &function.statements {
            for_each_expr_in_stmt(statement, &mut |expr| {
                collect_calls(expr, &mut |name, arity| {
                    let entry = arities.entry(name.to_owned()).or_insert(0);
                    *entry = (*entry).max(arity);
                });
            });
        }
    }
    arities
}

fn collect_calls(expr: &Expr, visit: &mut dyn FnMut(&str, usize)) {
    match expr {
        Expr::Call { name, args } => {
            visit(name, args.len());
            for arg in args {
                collect_calls(arg, visit);
            }
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            collect_calls(lhs, visit);
            collect_calls(rhs, visit);
        }
        Expr::Unary { expr, .. } | Expr::Deref(expr) | Expr::AddrOf(expr) => {
            collect_calls(expr, visit);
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

/// Visit every top-level expression in a statement.
pub fn for_each_expr_in_stmt(stmt: &Stmt, visit: &mut dyn FnMut(&Expr)) {
    match stmt {
        Stmt::Assign { value, .. } => visit(value),
        Stmt::Store { address, value } => {
            visit(address);
            visit(value);
        }
        Stmt::Eval(expr) => visit(expr),
        Stmt::IfGoto { cond, .. } => visit(cond),
        Stmt::Return(Some(expr)) => visit(expr),
        Stmt::Label(_) | Stmt::Goto(_) | Stmt::Return(None) | Stmt::Comment(_) => {}
    }
}

/// Collect every plain identifier referenced in an expression.
pub fn collect_idents(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Ident(name) => out.push(name.clone()),
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            collect_idents(lhs, out);
            collect_idents(rhs, out);
        }
        Expr::Unary { expr, .. } | Expr::Deref(expr) | Expr::AddrOf(expr) => {
            collect_idents(expr, out);
        }
        Expr::Call { args, .. } => {
            for arg in args {
                collect_idents(arg, out);
            }
        }
        Expr::Const(_)
        | Expr::Float(_)
        | Expr::Arg(_)
        | Expr::Str(_)
        | Expr::Addr { .. }
        | Expr::Unknown(_) => {}
    }
}

/// Number of parameters to declare for a recovered function.
pub fn effective_param_count(
    function: &Function,
    arities: &HashMap<String, usize>,
    is_main: bool,
) -> usize {
    if is_main {
        return 0;
    }
    let called_with = arities.get(&function.name).copied().unwrap_or(0);
    (function.params as usize).max(called_with)
}

/// Collect local variable names that need declarations in a function body.
///
/// Parameters (`argN`), `main`'s `argc`/`argv`, and known external data
/// symbols are excluded.
pub fn collect_locals(
    function: &Function,
    param_count: usize,
    is_main: bool,
    external_globals: &HashSet<String>,
) -> Vec<String> {
    let mut ordered: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |name: &str, ordered: &mut Vec<String>| {
        if seen.insert(name.to_owned()) {
            ordered.push(name.to_owned());
        }
    };

    for statement in &function.statements {
        if let Stmt::Assign { dst, .. } = statement {
            push(dst, &mut ordered);
        }
        for_each_expr_in_stmt(statement, &mut |expr| {
            let mut idents = Vec::new();
            collect_idents(expr, &mut idents);
            for name in idents {
                if is_local_candidate(&name) {
                    push(&name, &mut ordered);
                }
            }
        });
    }

    ordered
        .into_iter()
        .filter(|name| {
            if is_main && (name == "argc" || name == "argv") {
                return false;
            }
            if let Some(index) = name.strip_prefix("arg").and_then(|rest| rest.parse::<usize>().ok())
            {
                if index < param_count || is_main && index < 2 {
                    return false;
                }
            }
            !external_globals.contains(name)
        })
        .collect()
}

fn is_local_candidate(name: &str) -> bool {
    name.starts_with("var_")
        || name.starts_with("stack_")
        || (name.starts_with('t') && name[1..].chars().all(|c| c.is_ascii_digit()) && name.len() > 1)
}

/// Header comment shared by C-like emitters.
pub fn header_lines(
    image: &BinaryImage,
    language: Language,
    compiler: Option<&CompilerInfo>,
) -> String {
    let file = image
        .path
        .file_name()
        .map_or_else(|| image.path.display().to_string(), |name| name.to_string_lossy().into_owned());
    let mut out = String::new();
    out.push_str("// Reconstructed by nocs - best-effort decompilation.\n");
    out.push_str(&format!(
        "// Source: {} | container: {} | architecture: {}\n",
        file,
        image.format.name(),
        image.arch.name()
    ));
    let mut detail = format!("// Detected language: {}", language.display_name());
    if let Some(info) = compiler {
        detail.push_str(&format!(" | compiler/toolchain: {}", info.summary()));
    }
    out.push_str(&detail);
    out.push('\n');
    out
}

/// Turn a display name into a C identifier.
#[must_use]
pub fn c_ident(name: &str) -> String {
    sanitize_identifier(name)
}

/// Turn a display name into a C++ identifier.
#[must_use]
pub fn cpp_ident(name: &str) -> String {
    sanitize_identifier(&name.replace("::", "__"))
}

/// Turn a display name into a Rust identifier.
#[must_use]
pub fn rust_ident(name: &str) -> String {
    sanitize_identifier(&name.replace("::", "__"))
}

/// Turn a Go display name into an identifier computable in `package main`.
///
/// Dots and slashes are replaced so package-qualified symbols become valid
/// package-level identifiers, and `main`/`main.main` become `main_main` to
/// avoid colliding with the entry function emitted as `func main()`.
#[must_use]
pub fn go_ident(name: &str) -> String {
    let stripped = name.strip_prefix("main.").unwrap_or(name);
    let ident = sanitize_identifier(&stripped.replace(['/', '.'], "_"));
    if ident == "main" {
        "main_main".to_owned()
    } else {
        ident
    }
}

/// Escape text as a double-quoted C string literal.
#[must_use]
pub fn c_string_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for &byte in text.as_bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(byte)),
            other => out.push_str(&format!("\\{other:03o}")),
        }
    }
    out.push('"');
    out
}

/// Make arbitrary text safe for a single-line block/line comment.
#[must_use]
pub fn comment_safe(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect::<String>()
        .replace("*/", "* /")
}
