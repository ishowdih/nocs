# nocs

nocs ("no closed source") is a safe-Rust CLI tool that statically parses compiled binaries (ELF, PE/COFF, Mach-O, .pyc), fingerprints the source language and toolchain, lifts x86/x86-64 instructions to an IR, and emits best-effort readable source code (C, C++, Rust, Go, Python).

## Commands

- Check all targets: cargo check --all-targets
- Run test suite: cargo test
- Run single test / integration target: cargo test <test_name>
- Build release binary: cargo build --release (requires Rust 1.85+)

## Core Invariants & Boundaries

- **Strict Safe Rust:** `#![forbid(unsafe_code)]` is enforced across the codebase. Never introduce `unsafe` blocks or dependencies that require them without explicit approval.
- **Static Analysis Only:** Input binaries must only be parsed statically—never execute, load, or shell out to target binaries during analysis or tests.
- **Stdout vs. Stderr Contract:** `stdout` is strictly reserved for reconstructed source code (unless `-o` is passed). All logs, progress, and verbose diagnostics (`-v` / `-vv`) must go to `stderr` via `src/diag.rs`.
- **CLI & Output Stability:** Preserve existing CLI flags (`--language`, `--max-functions`, `-o`, `-v`) and `-o` path resolution rules (existing directory -> `<stem>.<ext>`, extensionless path -> append `<ext>`, explicit extension -> exact path).
- **Best-Effort Degradation:** Unsupported architectures, stripped binaries, or complex C++ constructs should gracefully degrade to stubs/comments rather than panicking.

## Architecture & Where to Edit

- `src/lib.rs`: End-to-end pipeline orchestration.
- `src/binary/:` Container parsing (ELF, PE/COFF, Mach-O, `.pyc`), sections, symbols, imports, and strings.
- `src/detect/`: Language scoring/evidence and compiler/packager fingerprinting.
- `src/decompile/`: Function recovery, runtime/boilerplate filtering, x86/x86-64 lifting to IR, Python marshal/skeleton decoding, and language-specific emitters.
- `src/cli.rs`, `src/output.rs`, `src/diag.rs`, `src/error.rs`: CLI flags, output path rules, `stderr` diagnostics, and structured error types.
- `tests/`: End-to-end CLI tests and per-language fixtures. Update or add fixture tests whenever detection heuristics, IR lifting, or emitter formatting changes.

## Deeper Docs

- Pipeline internals and architecture: `HOW-IT-WORKS.md`
- CLI usage and supported formats: `README.md`
