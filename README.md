# nocs — no closed source
<img width="1032" height="144" alt="nocs" src="https://github.com/user-attachments/assets/ee3a3a22-6e7d-4671-859d-2f549675a17d" />

`nocs` is a safe-Rust command-line tool that inspects compiled binaries, identifies the source language they were built from, fingerprints the compiler or packaging toolchain, and reconstructs readable source code on a best-effort basis.

It is intended for interoperability, malware triage, legacy-code recovery, and learning how a binary is structured. It is **not** a perfect decompiler: output is a readable reconstruction meant as a starting point for analysis, not guaranteed-compilable source.

## Features

- **Language detection** for:
  - C
  - C++
  - Rust
  - Go
  - Python (frozen applications and `.pyc` bytecode)
- **Binary format support**:
  - ELF
  - PE / COFF
  - Mach-O
  - Bare COFF object files
  - CPython `.pyc` files
- **Toolchain fingerprinting** for common compilers, runtimes, and packagers such as GCC, Clang, MSVC, rustc, Go, CPython, and PyInstaller.
- **Function recovery** from symbols, entry points, unwind metadata (`.pdata` / `.eh_frame_hdr`), and direct call targets.
- **Import and thunk resolution**, including PE IAT slots and indirect calls.
- **x86 / x86-64 lifting** into a simplified IR with control flow, calls, memory accesses, string references, and basic SSE handling.
- **Language-aware source emission** for C, C++, Rust, and Go, with runtime/boilerplate functions filtered out and C++ Itanium symbols demangled.
- **Python reconstruction** for `.pyc` files and frozen Python/PyInstaller executables.
- **Clean stdout by default**, with optional verbose diagnostics on stderr.
- **Language-aware output paths** for `-o`.

## Build

Requires Rust 1.85 or newer.

```sh
cargo build --release
```

The executable is written to:

```text
target/release/nocs
```

On Windows:

```powershell
target\release\nocs.exe
```

## Usage

```text
nocs <BINARY> [OPTIONS]
```

By default, reconstructed source is written to stdout and nothing else is printed there.

```sh
nocs ./hello
```

### Options

| Option | Description |
| --- | --- |
| `-v`, `--verbose` | Print diagnostics to stderr. Use `-vv` for detailed evidence and per-function progress. |
| `-o`, `--output <PATH>` | Write reconstructed source to `PATH` instead of stdout. |
| `--language <LANG>` | Override the detected language. Accepted values: `c`, `cpp` (aliases `c++`, `cxx`), `rust`, `go`, `python` (alias `py`). |
| `--max-functions <N>` | Maximum number of recovered functions to emit. Default: `256`. Must be at least `1`. |
| `-h`, `--help` | Show command help. |
| `-V`, `--version` | Show the version. |

### Output path behavior

`-o` adapts to what you pass:

- **Existing directory**: writes `<input-stem>.<language-extension>` inside it.
  ```sh
  nocs game.exe -o recovered/
  # -> recovered/game.cpp
  ```
- **Extensionless file target**: appends the detected language’s extension.
  ```sh
  nocs game.exe -o out
  # -> out.cpp
  ```
- **Explicit file with an extension**: used exactly as given.
  ```sh
  nocs game.exe -o renamed-source.cpp
  # -> renamed-source.cpp
  ```

Default extensions are `.c`, `.cpp`, `.rs`, `.go`, and `.py`.

## Examples

Detect and reconstruct source to stdout:

```sh
nocs ./closed-source-app
```

Save to a file while printing diagnostics:

```sh
nocs ./closed-source-app -v -o closed-source-app.c
```

Use verbose evidence diagnostics and choose the output extension automatically:

```sh
nocs game.exe --language cpp -vv -o recovered
# writes recovered.cpp
```

Limit the number of emitted functions:

```sh
nocs ./binary --max-functions 64
```

## How it works

1. **Parse** the binary into a normalized image using safe Rust: sections, symbols, imports, strings, build metadata, and Python metadata.
2. **Detect** the most likely source language by combining structural and metadata evidence (sections, symbols, imports, build info, strings, compiler/packager markers).
3. **Fingerprint** the compiler or packaging toolchain from `.comment` sections, build metadata, and runtime markers.
4. **Recover functions** from symbols, entry points, unwind tables, and call discovery, then classify them as entry, user, or runtime/boilerplate.
5. **Lift** x86/x86-64 instructions into a small IR, resolving calls, imports, thunks, strings, locals, and arguments.
6. **Emit** source in the detected language, filtering runtime functions and deduplicating definitions.

For Python:

- `.pyc` files are decoded from CPython marshal data to recover module structure, functions, arguments, docstrings, names, and constants.
- Frozen Python / PyInstaller executables report metadata, embedded module paths, and recovered strings as a Python skeleton.

## Verbose diagnostics

Diagnostics go to stderr and never pollute stdout. Normal verbose output includes phrases such as:

- `detected language: ... (confidence: ...)`
- `compiler/toolchain: ...`
- `sections analyzed: ...`
- `decompilation progress: ...`

Use `-vv` for evidence details, runner-up language, per-function lifting progress, and reconstruction statistics.

## Limitations

- Decompilation is **best-effort**. Reconstructed source may contain approximations, placeholder values, comments, or non-compiling constructs.
- Native lifting currently targets **x86 and x86-64**. Other recognized architectures are accepted but emitted as stubs rather than full instruction lifts.
- Floating-point/vector support is intentionally basic and focuses on common SSE patterns needed to preserve values and zero-initialized structures.
- Complex C++ features such as full vtable reconstruction, template bodies, exceptions, and RTTI are not fully recovered.
- Frozen Python/PyInstaller binaries are not fully unpacked into original modules; the tool currently emits a Python skeleton with metadata, paths, strings, and entry-point structure.
- Heavily optimized, stripped, packed, or obfuscated binaries may yield incomplete or misleading results.

## Safety

- Written in safe Rust with `#![forbid(unsafe_code)]`.
- The input binary is parsed and analyzed statically; it is never executed.
- Errors are reported with structured diagnostics and a non-zero exit status.

## Development

Run the test suite:

```sh
cargo test
```

Check all targets without running tests:

```sh
cargo check --all-targets
```

Project layout:

```text
src/
  binary/        Container, metadata, import, string, and Python parsing
  detect/        Language detection and compiler fingerprinting
  decompile/     Function recovery, x86 lifting, IR, names, Python, and emitters
  cli.rs         Command-line definition
  output.rs      Output path resolution and writing
  diag.rs        stderr diagnostics
  error.rs       Structured errors
  lib.rs         Pipeline orchestration
tests/           End-to-end CLI and per-language fixtures
```

## License

Licensed under MIT OR Apache-2.0.
