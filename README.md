# nocs
<img width="1032" height="144" alt="nocs" src="https://github.com/user-attachments/assets/ee3a3a22-6e7d-4671-859d-2f549675a17d" />

**no closed source** — a command-line tool that takes a compiled binary, works out what language it came from, and writes a best-effort reconstruction of its source in that language.

```sh
nocs ./hello -o hello
```

`nocs` uses static analysis only. It never executes or loads the target binary, and it is written entirely in safe Rust (`#![forbid(unsafe_code)]`).

> **Note:** this is not a replacement for Ghidra or IDA. The output is meant to be readable and structurally faithful. It is not guaranteed to compile or to match the original logic.

## Features

- **Language detection** for C, C++, Rust, Go and Python, scored from multiple pieces of evidence
- **Container parsing** for ELF, PE/COFF, Mach-O and `.pyc`
- **Toolchain fingerprinting** for GCC, Clang, MSVC, rustc, Go, CPython, PyInstaller and Nuitka
- **Decompilation** of x86 and x86-64 code, with runtime and boilerplate functions filtered out

| Input | Output |
| --- | --- |
| Native x86 / x86-64 | C, C++, Rust or Go source |
| `.pyc` bytecode | Python module skeleton (names, arguments, constants) |
| Frozen Python apps (PyInstaller, Nuitka) | `main()` skeleton with recovered strings and packager details |
| Other architectures | Annotated stubs |

## Installation

Building from source requires Rust 1.85 or newer.
**Linux:**
```sh
git clone https://github.com/ishowdih/nocs.git
cd nocs
cargo install --path .
```
**Windows**:
You can install the setup files from the releases.

## Usage

```sh
nocs <BINARY> [-v] [-o PATH] [--language LANG] [--max-functions N]
```

| Option | Description |
| --- | --- |
| `-o`, `--output PATH` | Write to a file or directory instead of stdout |
| `-v`, `--verbose` | Show progress. Use `-vv` for detection evidence and per-function details |
| `--language LANG` | Skip detection: `c`, `cpp` (`c++`, `cxx`), `rust`, `go`, `python` (`py`) |
| `--max-functions N` | Maximum number of functions to emit (default: 256) |

### Examples

```sh
nocs ./hello                               # print reconstructed source
nocs ./hello -v -o hello.c                 # save it and show progress
nocs game.exe -o recovered/                # recovered/game.<ext> (directory must exist)
nocs game.exe --language cpp -vv -o out    # force C++, writes out.cpp
```

Source goes to stdout and all diagnostics go to stderr, so redirecting and piping are safe.

With `-o`, an existing directory receives `<input-name>.<ext>`, a path without an extension gets one added, and a path with an extension is used as is.

## How it works

```
load binary → detect language → fingerprint toolchain
            → recover functions → lift to IR → emit source
```

Detection combines independent signals (symbols, sections, runtime strings, imports) into a confidence score. If the best score is below 0.45, `nocs` stops and tells you its best guess. Pass `--language` to continue anyway.

See [HOW-IT-WORKS.md](HOW-IT-WORKS.md) for the full pipeline.

## Limitations

- One linear pass per function, with no interprocedural type inference
- No exception or SEH reconstruction
- Unsupported instructions are skipped
- No full Python bytecode decompilation, and frozen app modules are not unpacked

## Development

```sh
cargo check --all-targets
cargo test
cargo build --release
```

## Responsible use

Only analyze binaries you own or have permission to reverse engineer. Licenses and local laws may restrict decompilation.

## License

[MIT](LICENSE)
