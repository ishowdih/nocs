//! CLI behavior: output routing, verbose diagnostics, overrides and errors.

mod common;

use std::path::PathBuf;

use common::*;

fn c_fixture(dir: &tempfile::TempDir) -> PathBuf {
    write_fixture(dir.path(), "hello.bin", &c_elf())
}

#[test]
fn default_output_is_clean_source_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let out = run_args(&[path_arg(&input)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    assert!(out.stderr.is_empty(), "stderr: {}", stderr_text(&out));

    let source = stdout_text(&out);
    assert!(source.starts_with("// Reconstructed by nocs"));
    assert!(source.contains("int main(int argc, char **argv)"));
    assert!(source.contains("\"Hello from nocs test\""));
    assert!(!source.contains("[nocs]"));
    assert!(!source.contains("detected language:"));
    assert!(!source.contains("decompilation progress:"));
}

#[test]
fn short_and_long_verbose_match_stdout_and_log_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let baseline = stdout_text(&run_args(&[path_arg(&input)]));

    for flag in ["-v", "--verbose"] {
        let out = run_args(&[path_arg(&input), flag]);
        assert!(out.status.success(), "stderr: {}", stderr_text(&out));
        assert_eq!(stdout_text(&out), baseline, "{flag} changed stdout");

        let err = stderr_text(&out);
        for phrase in [
            "detected language: C",
            "confidence:",
            "compiler/toolchain: GCC 13.2.0",
            "sections analyzed:",
            "decompilation progress:",
        ] {
            assert!(err.contains(phrase), "{flag}: missing `{phrase}` in:\n{err}");
        }
    }
}

#[test]
fn double_verbose_adds_evidence_and_progress_detail() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let out = run_args(&[path_arg(&input), "-vv"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let err = stderr_text(&out);
    assert!(err.contains("evidence:"), "stderr: {err}");
    assert!(err.contains("runner-up language:"), "stderr: {err}");
    assert!(err.contains("decompilation progress: lifted"), "stderr: {err}");
    assert!(err.contains("writing reconstructed C source"), "stderr: {err}");
}

#[test]
fn explicit_output_file_writes_source_and_keeps_stdout_clean() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let baseline = stdout_text(&run_args(&[path_arg(&input)]));
    let target = dir.path().join("renamed.c");

    let out = run_args(&[path_arg(&input), "-o", path_arg(&target)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    let written = std::fs::read_to_string(&target).unwrap();
    assert_eq!(written, baseline);
}

#[test]
fn extensionless_output_uses_detected_language_extension() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let baseline = stdout_text(&run_args(&[path_arg(&input)]));
    let target = dir.path().join("out");

    let out = run_args(&[path_arg(&input), "-o", path_arg(&target)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    assert!(out.stdout.is_empty());
    assert!(!target.exists());
    let written = dir.path().join("out.c");
    assert!(written.is_file());
    assert_eq!(std::fs::read_to_string(written).unwrap(), baseline);
}

#[test]
fn extensionless_output_for_cpp_uses_cpp_extension() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_fixture(dir.path(), "shapes.bin", &cpp_elf());
    let target = dir.path().join("out");

    let out = run_args(&[path_arg(&input), "-o", path_arg(&target)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let written = dir.path().join("out.cpp");
    assert!(written.is_file());
    let source = std::fs::read_to_string(written).unwrap();
    assert!(source.contains("Detected language: C++"));
}

#[test]
fn extensionless_output_for_pyc_uses_python_extension() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_fixture(dir.path(), "demo.pyc", &pyc_bytes());
    let target = dir.path().join("reconstructed");

    let out = run_args(&[path_arg(&input), "-o", path_arg(&target)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let written = dir.path().join("reconstructed.py");
    assert!(written.is_file());
}

#[test]
fn output_directory_gets_suggested_file_name() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let baseline = stdout_text(&run_args(&[path_arg(&input)]));
    let out_dir = dir.path().join("reconstructed");
    std::fs::create_dir(&out_dir).unwrap();

    let out = run_args(&[path_arg(&input), "-o", path_arg(&out_dir)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    assert!(out.stdout.is_empty());
    let written = out_dir.join("hello.c");
    assert!(written.is_file());
    assert_eq!(std::fs::read_to_string(written).unwrap(), baseline);
}

#[test]
fn pyc_output_directory_uses_python_extension() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_fixture(dir.path(), "demo.pyc", &pyc_bytes());
    let out_dir = dir.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();

    let out = run_args(&[path_arg(&input), "-o", path_arg(&out_dir)]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let written = out_dir.join("demo.py");
    assert!(written.is_file());
    let source = std::fs::read_to_string(written).unwrap();
    assert!(source.contains("def main() -> None:"));
}

#[test]
fn max_functions_caps_emitted_functions() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let out = run_args(&[path_arg(&input), "--max-functions", "1"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let source = stdout_text(&out);
    assert!(source.contains("int main(int argc, char **argv)"));
    assert!(!source.contains("int64_t helper(int64_t arg0) {"));
    assert!(!source.contains("return 7"));
}

#[test]
fn language_override_accepts_cpp_alias() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let out = run_args(&[path_arg(&input), "--language", "c++"]);
    assert!(out.status.success(), "stderr: {}", stderr_text(&out));
    let source = stdout_text(&out);
    assert!(source.contains("Detected language: C++"));
    assert!(source.contains("#include <cstdint>"));
}

#[test]
fn missing_input_fails_with_actionable_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist.bin");
    let out = run_args(&[path_arg(&missing)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("error:"), "stderr: {err}");
    assert!(err.contains("failed to load binary"), "stderr: {err}");
    assert!(err.contains("failed to read input"), "stderr: {err}");
}

#[test]
fn directory_input_fails() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_args(&[path_arg(dir.path())]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("not a regular file"), "stderr: {err}");
}

#[test]
fn empty_input_fails() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_fixture(dir.path(), "empty.bin", b"");
    let out = run_args(&[path_arg(&input)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("empty"), "stderr: {err}");
}

#[test]
fn non_binary_text_input_fails() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_fixture(dir.path(), "notes.txt", b"just some plain text\n");
    let out = run_args(&[path_arg(&input)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("unsupported or unrecognized binary format"), "stderr: {err}");
}

#[test]
fn malformed_binaries_fail() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [("truncated_elf.bin", &b"\x7fELF"[..]), ("truncated_pe.exe", &b"MZ\x90\x00"[..])] {
        let input = write_fixture(dir.path(), name, bytes);
        let out = run_args(&[path_arg(&input)]);
        assert!(!out.status.success(), "{name} should fail");
        assert!(out.stdout.is_empty());
        let err = stderr_text(&out);
        assert!(err.contains("truncated or malformed"), "{name}: {err}");
    }
}

#[test]
fn write_failure_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let target = dir.path().join("missing-parent").join("out.c");
    let out = run_args(&[path_arg(&input), "-o", path_arg(&target)]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("failed to write output"), "stderr: {err}");
}

#[test]
fn max_functions_zero_is_rejected_by_cli() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let out = run_args(&[path_arg(&input), "--max-functions", "0"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("max-functions"), "stderr: {err}");
    assert!(err.contains('0'), "stderr: {err}");
}

#[test]
fn invalid_language_override_is_rejected_by_cli() {
    let dir = tempfile::tempdir().unwrap();
    let input = c_fixture(&dir);
    let out = run_args(&[path_arg(&input), "--language", "fortran"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = stderr_text(&out);
    assert!(err.contains("invalid value"), "stderr: {err}");
    assert!(err.contains("fortran"), "stderr: {err}");
}

#[test]
fn help_and_version_succeed() {
    let help = run_args(&["--help"]);
    assert!(help.status.success());
    let text = stdout_text(&help);
    assert!(text.contains("Usage:"), "stdout: {text}");
    assert!(text.contains("BINARY"), "stdout: {text}");
    assert!(text.contains("--verbose"), "stdout: {text}");
    assert!(text.contains("--language"), "stdout: {text}");
    assert!(help.stderr.is_empty());

    let version = run_args(&["--version"]);
    assert!(version.status.success());
    let text = stdout_text(&version);
    assert!(text.contains("nocs"), "stdout: {text}");
    assert!(text.contains(env!("CARGO_PKG_VERSION")), "stdout: {text}");
}
