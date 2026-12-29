# How `nocs` works, end to end

`nocs` is a safe-Rust CLI that takes a compiled binary, figures out what language it came from, and writes out a best-effort reconstruction of that program in the same language. It is not a full decompiler like Ghidra or IDA — it does a single linear pass per function and emits readable, compilable-shaped source rather than a byte-exact recovery of the original program.

The whole run is one pipeline in `src/lib.rs::run`:

```
CLI args → load binary → detect language → fingerprint toolchain
        → recover functions → lift to IR → emit source → resolve -o → write
```

Every stage reports to a diagnostics sink on **stderr**, while the generated source is the only thing on **stdout**.

---

## 1. Command line — `src/cli.rs`

`clap` defines the interface:

```
nocs <BINARY> [-v] [-o PATH] [--language LANG] [--max-functions N]
```

- `BINARY` is required.
- `-v` is a counter, so `-v` shows the main stages and `-vv` adds evidence, per-function lifting details, skipped functions, etc.
- `--language` accepts `c`, `cpp`/`c++`/`cxx`, `rust`, `go`, `python`/`py`, and skips detection if supplied.
- `--max-functions` defaults to 256 and rejects 0.

`main` calls `run`, prints any error, and exits non-zero on failure.

---

## 2. Loading the binary — `src/binary/`

`BinaryImage::load` parses the file into one normalized structure:

- **Format and architecture** — ELF, PE/COFF, or Mach-O, x86/x86-64 or another arch, bitness, endianness, entry point, image base.
- **Sections** — name, address, size, file offset, bytes, executable/writable flags.
- **Symbols** — name, address, size, function/global flags.
- **Imports and libraries** — imported symbol, source library, and (for PE) the IAT slot address.
- **Strings** — printable ASCII/UTF-8 and UTF-16LE runs with the virtual address each one maps to.
- **Build metadata** — Go `buildinfo`, MSVC Rich header, CPython `.pyc` header, plus PyInstaller/frozen markers.

The main parsing uses the `object` crate; `src/binary/pe.rs` adds what `object` does not expose (IAT slots and the Rich header), and `src/binary/buildinfo.rs` and `src/binary/strings.rs` handle runtime metadata and string extraction. All reads are bounds-checked, and recoverable problems become entries in `image.warnings` instead of hard failures. The module is `#![forbid(unsafe_code)]` like the rest of the crate.

---

## 3. Language detection — `src/detect/`

Detection is evidence-based, not a single magic check. `heuristics.rs` runs a set of checks and produces `Evidence { language, signal, description, strength }` items. Strength is a probability-like value from `0.2` (hint) to `0.95` (definitive). Examples of signals:

- **C** — `main` symbol, libc CRT imports (`printf`, `malloc`, …), `.comment` GCC/Clang strings, `.eh_frame`.
- **C++** — Itanium-mangled symbols (`_ZN…`), vtables/typeinfo (`_ZTV`, `_ZTI`), `.gcc_except_table`, `libstdc++`/`GLIBCXX` strings.
- **Rust** — `_ZN…17h<hash>E` mangled symbols, `/rustc/…` panic paths, `rustc version …`, Rust panic strings.
- **Go** — `.gopclntab`, `.go.buildinfo`, `runtime.` symbols, `go1.xx` strings, `goroutine` panic text.
- **Python** — PyInstaller cookie/`PYZ` archive, `_MEIPASS`, `libpython`, `.pyc` magic bytes.

For each language the strengths are combined with a **noisy-OR**:

```
confidence = 1 - Π(1 - strength_i)   // capped at 0.995
```

so more independent evidence pushes confidence up without ever reaching certainty. The best language is accepted only at **≥ 0.45** (`MIN_CONFIDENCE`); below that, `nocs` errors with the best guess and its confidence unless you pass `--language`. Ties are broken by the fixed order C, C++, Rust, Go, Python.

---

## 4. Toolchain fingerprinting — `src/detect/compiler.rs`

Separately from the language, `detect_compiler` identifies the compiler or packer and, where possible, a version:

- GCC/Clang from `.comment` and version strings,
- MSVC from the Rich header (highest toolchain build),
- `rustc` from embedded version strings,
- Go from `buildinfo`,
- PyInstaller/Nuitka/CPython from frozen-app markers.

This feeds both the verbose `compiler/toolchain:` line and the comment header of the generated file. It is descriptive only; it does not change how code is lifted.

---

## 5. Native decompilation — `src/decompile/`

### 5a. Function recovery — `functions.rs`

`functions::recover` builds a list of `FunctionSpan { start, end, name, raw_name, class, is_entry }` from several sources:

1. Function symbols and their sizes.
2. The entry point.
3. Direct call targets found by disassembling executable sections with `iced-x86`.
4. x86 prologue patterns and gaps between known functions.

Each span gets a name via `names.rs` (demangling for Rust/C++/Go, sanitization for identifiers) and a class: `Entry`, `User`, or `Runtime`. A `Resolver` maps addresses to readable names, including **PE IAT slots** so indirect `call [__imp_printf]` becomes `printf(...)`, and import thunks are recorded so they can be skipped.

### 5b. Selection and filtering — `mod.rs`

`decompile_native` then:

- drops import thunks and `Runtime` functions (CRT/Go runtime/panic machinery),
- keeps exactly one entry point, preferring a real `main`/`main.main` over the raw ELF/PE stub,
- removes duplicate definitions by name,
- stops at `--max-functions`, counting the rest as `user_skipped`.
- counts secondary entries and duplicate user definitions as `user_skipped`, never as runtime boilerplate.

The counters (`recovered`, `emitted`, `runtime_skipped`, `user_skipped`, `instructions`) become the `reconstruction stats:` diagnostic.

### 5c. x86 lifting — `x86.rs`

Each selected function is disassembled and symbolically executed:

- Registers hold symbolic `Expr` values instead of concrete numbers.
- Stack slots become named locals (`var_4`, `stack_0`) or arguments (`Arg(n)`), depending on the calling convention and stack offset.
- `cmp`/`test` set a comparison state; the following `jcc` becomes `if (cond) goto label`.
- Arithmetic, bitwise ops, shifts, loads/stores, and simple SSE/XMM moves map to IR expressions; constants are folded where possible, and float immediates are preserved as IEEE-754 bits.
- Direct and indirect/IAT calls become call statements; return values are assigned to a temporary only when actually used, and no fake `void` return is invented.
- Unsupported instructions are skipped and noted rather than aborting the function.

Non-x86 architectures are recognized but emitted as annotated stubs.

### 5d. IR — `ir.rs`

The lifter produces `Function { name, class, params, statements, … }` with `Stmt` (assign, store, call, branch, goto, label, return) and `Expr` (constants, registers/locals, binary/unary ops, comparisons, calls, memory access). This is the shared contract between the lifter and all emitters.

### 5e. Emitters — `emit/`

Each target language has its own emitter, sharing helpers for call arity, identifier collection, locals, and header comments:

- **C** (`emit/c.rs`) — includes, prototypes, `if/goto` control flow, libc prototypes.
- **C++** (`emit/cpp.rs`) — delegates to the C emitter with C++ includes; demangled `Namespace::fn` becomes a valid free function while keeping the original name in comments.
- **Rust** (`emit/rust.rs`) — recovered functions become `unsafe fn`, entry becomes `fn main`, and libc calls get `extern "C"` declarations.
- **Go** (`emit/go.rs`) — `package main`, entry becomes `func main()`, only referenced stdlib imports are added, pointer math pulls in `unsafe`.

Call arities are inferred globally first so a callee's declaration and every call site agree on argument count.

---

## 6. Python path — `src/decompile/python.rs`

Python skips the native pipeline:

- **`.pyc` input** — a small bounded marshal reader recovers the code-object tree (names, arguments, constants) and renders a valid module skeleton.
- **Frozen/PyInstaller/Nuitka binary** — it emits a `main()` skeleton with recovered strings, runtime details, and packager info rather than pretending to unpack the original modules.

This is deliberately honest: it reconstructs structure, not the original `.py` files.

---

## 7. Output — `src/output.rs`

`resolve_output_path` turns `-o` into a concrete path:

- no `-o` → stdout,
- existing directory → `<input-stem>.<ext>` inside it,
- extensionless file like `-o out` → `out.c`, `out.cpp`, `out.rs`, `out.go`, or `out.py` based on the detected language,
- explicit extension → kept exactly as given.

Unusable paths (empty, directory clash, inaccessible) become structured `InvalidOutputPath` errors. `write_output` then writes bytes and maps I/O failures to `WriteOutput`.

So `nocs random-binary.exe -o out` produces `out.c` if it detects C, `out.cpp` for C++, and so on.

---

## 8. Diagnostics and errors

- `src/diag.rs` provides `Reporter`, `diag!`, and `detail!`. Level 1 is shown with `-v`, level 2 with `-vv`.
- The stable verbose phrases are `detected language:`, `confidence:`, `compiler/toolchain:`, `sections analyzed:`, and `decompilation progress:`.
- `src/error.rs` defines structured errors (load, detection, decompile, output) that carry actionable context; `run` adds the input path with `anyhow::Context`.

---

## 9. Safety and limitations

- `#![forbid(unsafe_code)]` is enforced crate-wide.
- All parsing is bounds-checked and warning-driven; a malformed section does not take down the run.
- Reconstruction is **best-effort**: one linear pass per function, no interprocedural type inference, no exception/SEH reconstruction, no full Python bytecode decompilation, and non-x86 code is stubbed.
- Generated source is meant to be readable and structurally faithful — not guaranteed to compile unchanged or match the original logic exactly.

---

### One-line mental model

`nocs` = **parse the container → score language evidence → fingerprint the toolchain → recover function boundaries → symbolically lift x86 into a small IR → print that IR as C/C++/Rust/Go (or a Python skeleton) → send diagnostics to stderr and source to stdout or `-o`.**
