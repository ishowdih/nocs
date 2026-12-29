//! End-to-end decompilation tests for each supported source language.

mod common;

use common::*;

#[test]
fn decompiles_c_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "hello.bin", &c_elf());
    let out = run_args(&[path_arg(&path)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    assert!(out.stderr.is_empty(), "stderr: {}", stderr_text(&out));

    let source = stdout_text(&out);
    assert!(source.starts_with("// Reconstructed by nocs"));
    assert!(source.contains("#include <stdint.h>"));
    assert!(source.contains("Detected language: C"));
    assert!(source.contains("GCC 13.2.0"));
    assert!(source.contains("int main(int argc, char **argv)"));
    assert!(source.contains("\"Hello from nocs test\""));
    assert!(source.contains("helper2(\"Hello from nocs test\")"));
    assert!(source.contains("int64_t helper(int64_t arg0)"));
    assert!(source.contains("(arg0 + 1)"));
    assert!(source.contains("return 7"));
    assert!(!source.contains("[nocs]"));
}

#[test]
fn verbose_reports_detection_and_compiler_for_c() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "hello.bin", &c_elf());
    let out = run_args(&[path_arg(&path), "-v"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("detected language: C"), "stderr: {err}");
    assert!(err.contains("confidence:"), "stderr: {err}");
    assert!(err.contains("compiler/toolchain: GCC 13.2.0"), "stderr: {err}");
    assert!(err.contains("sections analyzed:"), "stderr: {err}");
    assert!(err.contains("decompilation progress:"), "stderr: {err}");
}

#[test]
fn decompiles_cpp_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "shapes.bin", &cpp_elf());
    let out = run_args(&[path_arg(&path), "-v"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("detected language: C++"), "stderr: {err}");
    assert!(err.contains("compiler/toolchain: GCC 13.2.0"), "stderr: {err}");

    let source = stdout_text(&out);
    assert!(source.contains("Detected language: C++"));
    assert!(source.contains("#include <cstdint>"));
    assert!(source.contains("using std::int64_t;"));
    assert!(source.contains("Shape__area"));
    assert!(source.contains("Shape__resize"), "source:\n{source}");
    assert!(source.contains("int64_t Shape__area(void)"));
    assert!(source.contains("return 42"));
    assert!(source.contains("int main(int argc, char **argv)"));
    assert!(source.contains("Shape__area()"));
    assert!(source.contains("Recovered from C++ symbol: Shape::area"));
    // vtable/typeinfo are data symbols, not reconstructed functions.
    assert!(!source.contains("vtable_for_Shape("));
}

#[test]
fn decompiles_rust_fixture_and_skips_stdlib() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "hello_rs.bin", &rust_elf());
    let out = run_args(&[path_arg(&path), "--verbose"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("detected language: Rust"), "stderr: {err}");
    assert!(err.contains("compiler/toolchain: rustc 1.84.0"), "stderr: {err}");

    let source = stdout_text(&out);
    assert!(source.contains("Detected language: Rust"));
    assert!(source.contains("fn main()"));
    assert!(source.contains("pub unsafe fn hello__helper("));
    assert!(source.contains("mut arg0: i64"));
    assert!(source.contains("hello__helper(5i64)"));
    assert!(source.contains("return (arg0 + 1i64)"), "source:\n{source}");
    assert!(!source.contains("core__fmt__write"));
    assert!(!source.contains("_ZN5hello"));
}

#[test]
fn decompiles_go_fixture_with_stdlib_import() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "go_app.bin", &go_elf());
    let out = run_args(&[path_arg(&path), "-v"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("detected language: Go"), "stderr: {err}");
    assert!(err.contains("compiler/toolchain: Go 1.22.1"), "stderr: {err}");

    let source = stdout_text(&out);
    assert!(source.contains("Detected language: Go"));
    assert!(source.contains("package main"));
    assert!(source.contains("import \"fmt\""));
    assert!(source.contains("func main()"));
    assert!(source.contains("fmt.Println(\"Hello from Go fixture\")"));
    assert!(source.contains("func helper() int64"));
    assert!(source.contains("return 7"));
    assert!(source.contains("func main.main(") == false);
    assert!(source.contains("Runtime/boilerplate functions omitted: 2"));
    assert!(!source.contains("func runtime.main"));
    assert!(!source.contains("func fmt.Println"));
}

#[test]
fn decompiles_python_pyc_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "demo.pyc", &pyc_bytes());
    let out = run_args(&[path_arg(&path), "--verbose"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("detected language: Python"), "stderr: {err}");
    assert!(err.contains("compiler/toolchain: CPython 3.8"), "stderr: {err}");
    assert!(err.contains("decompilation progress:"), "stderr: {err}");

    let source = stdout_text(&out);
    assert!(source.starts_with("#!/usr/bin/env python3"));
    assert!(source.contains("# CPython bytecode version: 3.8"));
    assert!(source.contains("Module docstring for pyc fixture."));
    assert!(source.contains("MODULE_CONSTANT"));
    assert!(source.contains("def helper(x) -> None:"));
    assert!(source.contains("HELPER_CONSTANT"));
    assert!(source.contains("def main() -> None:"));
    assert!(source.contains("MAIN_CONSTANT"));
    assert!(source.contains("if __name__ == \"__main__\":"));
    assert!(source.contains("    main()"));
}

#[test]
fn decompiles_frozen_python_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "frozen_app", &frozen_python_elf());
    let out = run_args(&[path_arg(&path), "-v"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("detected language: Python"), "stderr: {err}");
    assert!(
        err.contains("compiler/toolchain: PyInstaller (CPython 3.11)"),
        "stderr: {err}"
    );

    let source = stdout_text(&out);
    assert!(source.starts_with("#!/usr/bin/env python3"));
    assert!(source.contains("Frozen application"));
    assert!(source.contains("PyInstaller"));
    assert!(source.contains("CPython 3.11"));
    assert!(source.contains("Recovered entry symbol: main"));
    assert!(source.contains("def main() -> int:"));
    assert!(source.contains("sys.exit(main())"));
    assert!(source.contains("RECOVERED_STRINGS"));
    assert!(source.contains("PyInstaller"));
    assert!(source.contains("app/main.py"));
    assert!(!source.contains("fn main"));
}

#[test]
fn unknown_binary_requires_language_override() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "unknown.bin", &unknown_elf());

    let failed = run_args(&[path_arg(&path), "-v"]);
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    let err = stderr_text(&failed);
    assert!(err.contains("detected language: C (confidence: 0.20)"), "stderr: {err}");
    assert!(err.contains("could not detect the source language"), "stderr: {err}");
    assert!(err.contains("--language"), "stderr: {err}");

    let forced = run_args(&[path_arg(&path), "--language", "c"]);
    assert!(forced.status.success(), "stderr: {}", stderr_text(&forced));
    let source = stdout_text(&forced);
    assert!(source.contains("void entry(void)"));
    assert!(source.contains("Detected language: C"));
}

#[test]
fn language_override_switches_emitter_on_known_binary() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "hello.bin", &c_elf());
    let out = run_args(&[path_arg(&path), "--language", "rust"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let source = stdout_text(&out);
    assert!(source.contains("Detected language: Rust"));
    assert!(source.contains("fn main()"));
    assert!(source.contains("pub unsafe fn helper2("));
    assert!(!source.contains("#include <stdint.h>"));
}

#[test]
fn rust_emitter_preserves_lifted_branches() {
    let dir = tempfile::tempdir().unwrap();
    // test edi, edi; je L_done; mov eax, 1; jmp L_done; L_done: ret
    let code = vec![
        0x85, 0xff, 0x74, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x00, 0xc3,
    ];
    let bytes = build_elf(
        0x0040_1000,
        vec![SectionSpec::exec(".text", 0x0040_1000, code)],
        vec![SymSpec::func("main", 0x0040_1000, 12)],
    );
    let path = write_fixture(dir.path(), "branch.bin", &bytes);
    let out = run_args(&[path_arg(&path), "--language", "rust"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let source = stdout_text(&out);

    assert!(source.contains("fn main()"), "source:\n{source}");
    assert!(source.contains("match state"), "source:\n{source}");
    assert!(source.contains("state ="), "source:\n{source}");
    assert!(source.contains("if "), "source:\n{source}");
    assert!(!source.contains("/* goto"), "source:\n{source}");
}
