//! C and C++ source emitter.

use std::collections::HashSet;

use crate::binary::BinaryImage;
use crate::decompile::emit::{
    c_ident, call_arities, collect_idents, collect_locals, comment_safe, cpp_ident,
    effective_param_count, for_each_expr_in_stmt, header_lines,
};
use crate::decompile::functions::Resolver;
use crate::decompile::ir::{BinOp, CmpOp, Expr, Function, Stmt, UnOp};
use crate::detect::{CompilerInfo, Language};

const KNOWN_C_FUNCTIONS: &[&str] = &[
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "scanf", "fscanf", "sscanf", "puts", "putchar", "fputs", "fputc", "putc", "getchar", "fgets",
    "fgetc", "getc", "gets", "fopen", "fclose", "fread", "fwrite", "fseek", "ftell", "fflush",
    "remove", "rename", "perror", "malloc", "calloc", "realloc", "free", "exit", "abort", "atexit",
    "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtod", "getenv", "system",
    "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strcpy", "strncpy", "strcat",
    "strncat", "strcmp", "strncmp", "strchr", "strrchr", "strstr", "strdup", "qsort", "bsearch",
    "abs", "labs", "rand", "srand", "time", "clock", "sin", "cos", "tan", "sqrt", "pow", "floor",
    "ceil", "round", "fabs", "isalpha", "isdigit", "isspace", "isalnum", "tolower", "toupper",
    "assert", "__assert_fail", "longjmp", "setjmp", "signal", "raise", "open", "close", "read",
    "write", "stat", "fstat", "unlink", "mkdir", "rmdir", "ioctl", "fcntl", "socket", "connect",
    "bind", "listen", "accept", "send", "recv", "pthread_create", "pthread_join", "pthread_mutex_lock",
    "pthread_mutex_unlock", "pthread_exit", "dlopen", "dlsym", "dlclose", "dlerror", "fork", "execve",
    "waitpid", "getpid", "getppid", "kill", "sleep", "usleep", "nanosleep", "mmap", "munmap",
    "gettimeofday", "clock_gettime", "localtime", "gmtime", "strftime", "localtime_r", "gmtime_r",
];

/// Emit a C source file.
#[must_use]
pub fn emit(
    image: &BinaryImage,
    functions: &[Function],
    resolver: &Resolver,
    compiler: Option<&CompilerInfo>,
) -> String {
    emit_like(image, functions, resolver, compiler, false)
}

/// Shared C/C++ emitter.
#[must_use]
pub fn emit_like(
    image: &BinaryImage,
    functions: &[Function],
    resolver: &Resolver,
    compiler: Option<&CompilerInfo>,
    cpp: bool,
) -> String {
    let mut out = header_lines(image, if cpp { Language::Cpp } else { Language::C }, compiler);
    out.push('\n');
    if cpp {
        out.push_str("#include <cstdint>\n");
        out.push_str("#include <cstddef>\n");
        out.push_str("#include <cstdio>\n");
        out.push_str("#include <cstdlib>\n");
        out.push_str("#include <cstring>\n\n");
        out.push_str("using std::int64_t;\n");
        out.push_str("using std::uint64_t;\n\n");
    } else {
        out.push_str("#include <stdint.h>\n");
        out.push_str("#include <stddef.h>\n");
        out.push_str("#include <stdio.h>\n");
        out.push_str("#include <stdlib.h>\n");
        out.push_str("#include <string.h>\n\n");
    }

    let map_ident = |name: &str| if cpp { cpp_ident(name) } else { c_ident(name) };
    let referenced = referenced_idents(functions);
    let data_symbols: HashSet<&str> = resolver.data_symbols.values().map(String::as_str).collect();
    let external_globals: HashSet<String> = referenced
        .into_iter()
        .filter(|name| data_symbols.contains(name.as_str()))
        .collect();

    // External data symbols referenced by the lifted code.
    let mut emitted_globals: Vec<String> = Vec::new();
    let mut global_names: Vec<String> = external_globals.iter().cloned().collect();
    global_names.sort();
    for name in &global_names {
        let ident = map_ident(name);
        if emitted_globals.contains(&ident) {
            continue;
        }
        out.push_str(&format!("extern int64_t {ident};\n"));
        emitted_globals.push(ident);
    }
    if !emitted_globals.is_empty() {
        out.push('\n');
    }

    let arities = call_arities(functions);
    // Only a function actually named `main` reserves the C entry-point name.
    // An arbitrary entry stub must not cause a real user function named
    // `main` to be discarded as a duplicate.
    let main_index = functions.iter().position(|function| {
        function.name == "main" || (cpp && function.name.trim_start_matches('_') == "main")
    });

    // Avoid duplicate output identifiers (for example duplicate `main`
    // entries or identically named constructors), and record what was skipped.
    let mut emitted_flags = vec![true; functions.len()];
    let mut output_names: HashSet<String> = HashSet::new();
    if main_index.is_some() {
        output_names.insert("main".to_owned());
    }
    let mut skipped_notes: Vec<String> = Vec::new();
    for (index, function) in functions.iter().enumerate() {
        if Some(index) == main_index {
            continue;
        }
        let output_name = if cpp {
            cpp_ident(&function.name)
        } else {
            c_ident(&function.name)
        };
        if !output_names.insert(output_name.clone()) {
            emitted_flags[index] = false;
            skipped_notes.push(format!(
                "skipped function '{}' at 0x{:x}: duplicate output name '{}'",
                function.name, function.address, output_name
            ));
        }
    }
    for note in &skipped_notes {
        out.push_str(&format!("// note: {}\n", comment_safe(note)));
    }
    if !skipped_notes.is_empty() {
        out.push('\n');
    }

    // Extern declarations for callees that are not among the emitted functions.
    let emitted_raw_names: HashSet<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    let mut declared_externs: Vec<String> = Vec::new();
    for function in functions {
        for target in &function.call_targets {
            if emitted_raw_names.contains(target.as_str()) {
                continue;
            }
            if KNOWN_C_FUNCTIONS.contains(&target.as_str()) {
                continue;
            }
            if cpp && (target.contains("::") || target.starts_with("operator") || target.starts_with("std")) {
                continue;
            }
            let ident = map_ident(target);
            if declared_externs.contains(&ident) {
                continue;
            }
            if cpp {
                out.push_str(&format!("extern int64_t {ident}(...);\n"));
            } else {
                out.push_str(&format!("extern int64_t {ident}();\n"));
            }
            declared_externs.push(ident);
        }
    }
    if !declared_externs.is_empty() {
        out.push('\n');
    }

    // Forward declarations.
    let mut prototypes = String::new();
    for (index, function) in functions.iter().enumerate() {
        if !emitted_flags[index] {
            continue;
        }
        let is_main = Some(index) == main_index;
        if is_main {
            continue;
        }
        let (ret, name, params) = signature(function, &arities, false, cpp);
        prototypes.push_str(&format!("{ret} {name}({params});\n"));
    }
    if !prototypes.is_empty() {
        out.push_str(&prototypes);
        out.push('\n');
    }

    for (index, function) in functions.iter().enumerate() {
        if !emitted_flags[index] {
            continue;
        }
        let is_main = Some(index) == main_index;
        let (ret, name, params) = signature(function, &arities, is_main, cpp);
        if cpp && !is_main && name != function.name {
            out.push_str(&format!(
                "// Recovered from C++ symbol: {}\n",
                comment_safe(&function.name)
            ));
        }
        out.push_str(&format!("{ret} {name}({params}) {{\n"));
        let renderer = CEmitter {
            cpp,
            is_main,
            returns_value: function.returns_value,
        };
        let param_count = if is_main {
            2
        } else {
            effective_param_count(function, &arities, false)
        };
        let mut locals = collect_locals(function, param_count, is_main, &external_globals);
        if is_main {
            // `main` only declares argc/argv; additional recovered argument
            // references (arg2, arg3, ...) need local declarations too.
            for index in extra_main_args(function) {
                let name = format!("arg{index}");
                if !locals.contains(&name) {
                    locals.push(name);
                }
            }
        }
        for local in &locals {
            out.push_str(&format!("    int64_t {};\n", map_ident(local)));
        }
        if !locals.is_empty() {
            out.push('\n');
        }
        for note in &function.notes {
            out.push_str(&format!("    /* note: {} */\n", comment_safe(note)));
        }
        for statement in &function.statements {
            renderer.render_stmt(statement, &mut out);
        }
        out.push_str("}\n\n");
    }

    out
}

fn extra_main_args(function: &Function) -> Vec<u32> {
    let mut indices = Vec::new();
    for statement in &function.statements {
        for_each_expr_in_stmt(statement, &mut |expr| {
            collect_arg_indices(expr, &mut indices);
        });
    }
    indices.retain(|index| *index >= 2);
    indices.sort_unstable();
    indices.dedup();
    indices
}

fn collect_arg_indices(expr: &Expr, out: &mut Vec<u32>) {
    match expr {
        Expr::Arg(index) => out.push(*index),
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            collect_arg_indices(lhs, out);
            collect_arg_indices(rhs, out);
        }
        Expr::Unary { expr, .. } | Expr::Deref(expr) | Expr::AddrOf(expr) => {
            collect_arg_indices(expr, out);
        }
        Expr::Call { args, .. } => {
            for arg in args {
                collect_arg_indices(arg, out);
            }
        }
        Expr::Const(_)
        | Expr::Float(_)
        | Expr::Ident(_)
        | Expr::Str(_)
        | Expr::Addr { .. }
        | Expr::Unknown(_) => {}
    }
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

fn signature(
    function: &Function,
    arities: &std::collections::HashMap<String, usize>,
    is_main: bool,
    cpp: bool,
) -> (String, String, String) {
    if is_main {
        return (
            "int".to_owned(),
            "main".to_owned(),
            "int argc, char **argv".to_owned(),
        );
    }
    let name = if cpp {
        cpp_ident(&function.name)
    } else {
        c_ident(&function.name)
    };
    let ret = if function.returns_value {
        "int64_t"
    } else {
        "void"
    };
    let count = effective_param_count(function, arities, false);
    let params = if count == 0 {
        "void".to_owned()
    } else {
        (0..count)
            .map(|index| format!("int64_t arg{index}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    (ret.to_owned(), name, params)
}

struct CEmitter {
    cpp: bool,
    is_main: bool,
    returns_value: bool,
}

impl CEmitter {
    fn ident(&self, name: &str) -> String {
        if self.cpp {
            cpp_ident(name)
        } else {
            c_ident(name)
        }
    }

    fn expr(&self, expr: &Expr) -> String {
        match expr {
            Expr::Const(value) => format_const(*value),
            Expr::Float(bits) => format_float(*bits),
            Expr::Ident(name) => self.ident(name),
            Expr::Arg(index) => {
                if self.is_main {
                    match index {
                        0 => "argc".to_owned(),
                        1 => "argv".to_owned(),
                        other => format!("arg{other}"),
                    }
                } else {
                    format!("arg{index}")
                }
            }
            Expr::Str(text) => crate::decompile::emit::c_string_literal(text),
            Expr::Addr { address, name } => match name {
                Some(name) => format!("(&{})", self.ident(name)),
                None => format!("((void *)0x{address:x}ULL)"),
            },
            Expr::Bin { op, lhs, rhs } => {
                let lhs = self.expr(lhs);
                let rhs = self.expr(rhs);
                match op {
                    BinOp::Shr => {
                        format!("((int64_t)(((uint64_t)({lhs})) >> ({rhs})))")
                    }
                    BinOp::Sar => {
                        format!("((int64_t)({lhs}) >> ({rhs}))")
                    }
                    _ => format!("({lhs} {} {rhs})", bin_symbol(*op)),
                }
            }
            Expr::Unary { op, expr } => {
                let inner = self.expr(expr);
                match op {
                    UnOp::Neg => format!("(-({inner}))"),
                    UnOp::BitNot => format!("(~({inner}))"),
                    UnOp::Not => format!("(!({inner}))"),
                }
            }
            Expr::Deref(expr) => format!("(*((int64_t *)({})))", self.expr(expr)),
            Expr::AddrOf(expr) => format!("(&({}))", self.expr(expr)),
            Expr::Call { name, args } => {
                let rendered: Vec<String> = args.iter().map(|arg| self.expr(arg)).collect();
                format!("{}({})", self.ident(name), rendered.join(", "))
            }
            Expr::Cmp { op, lhs, rhs } => {
                let lhs = self.expr(lhs);
                let rhs = self.expr(rhs);
                match op {
                    CmpOp::Eq | CmpOp::Ne | CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                        format!("(({lhs}) {} ({rhs}))", cmp_symbol(*op))
                    }
                    CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge => format!(
                        "((uint64_t)({lhs}) {} (uint64_t)({rhs}))",
                        cmp_symbol(*op)
                    ),
                }
            }
            Expr::Unknown(text) => format!("((int64_t)0 /* {} */)", comment_safe(text)),
        }
    }

    fn render_stmt(&self, statement: &Stmt, out: &mut String) {
        match statement {
            Stmt::Label(label) => out.push_str(&format!("{label}:\n")),
            Stmt::Assign { dst, value } => {
                out.push_str(&format!("    {} = {};\n", self.ident(dst), self.expr(value)));
            }
            Stmt::Store { address, value } => {
                out.push_str(&format!(
                    "    *((int64_t *)({})) = {};\n",
                    self.expr(address),
                    self.expr(value)
                ));
            }
            Stmt::Eval(expr) => out.push_str(&format!("    {};\n", self.expr(expr))),
            Stmt::IfGoto { cond, target } => {
                out.push_str(&format!("    if ({}) goto {target};\n", self.expr(cond)));
            }
            Stmt::Goto(target) => out.push_str(&format!("    goto {target};\n")),
            Stmt::Return(Some(value)) => {
                if self.is_main {
                    out.push_str(&format!("    return (int)({});\n", self.expr(value)));
                } else if self.returns_value {
                    out.push_str(&format!("    return {};\n", self.expr(value)));
                } else {
                    if matches!(value, Expr::Call { .. }) {
                        out.push_str(&format!("    {};\n", self.expr(value)));
                    }
                    out.push_str("    return;\n");
                }
            }
            Stmt::Return(None) => {
                if self.is_main {
                    out.push_str("    return 0;\n");
                } else {
                    out.push_str("    return;\n");
                }
            }
            Stmt::Comment(text) => {
                out.push_str(&format!("    /* {} */\n", comment_safe(text)));
            }
        }
    }
}

fn format_const(value: i64) -> String {
    if value == i64::MIN {
        return "((int64_t)0x8000000000000000ULL)".to_owned();
    }
    if let Ok(small) = i32::try_from(value) {
        small.to_string()
    } else {
        format!("((int64_t)0x{:x}ULL)", value as u64)
    }
}

fn format_float(bits: u64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{Architecture, BinaryFormat};
    use crate::decompile::ir::FunctionClass;

    fn synthetic_image() -> BinaryImage {
        BinaryImage {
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
        }
    }

    fn function(name: &str, class: FunctionClass) -> Function {
        Function {
            address: 0x1000,
            size: 1,
            name: name.to_owned(),
            raw_name: None,
            class,
            params: 0,
            returns_value: false,
            statements: vec![Stmt::Return(None)],
            instruction_count: 1,
            call_targets: Vec::new(),
            string_refs: Vec::new(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn non_main_entry_does_not_drop_real_main() {
        let image = synthetic_image();
        let resolver = Resolver::default();
        let functions = vec![
            function("entry", FunctionClass::Entry),
            function("main", FunctionClass::User),
        ];
        let source = emit_like(&image, &functions, &resolver, None, false);

        assert!(source.contains("void entry(void)"), "source:\n{source}");
        assert!(source.contains("int main(int argc, char **argv)"), "source:\n{source}");
        assert!(!source.contains("duplicate output name 'main'"), "source:\n{source}");
    }
}
