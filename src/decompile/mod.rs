//! Decompilation pipeline: function recovery, x86 lifting and source emission.

pub mod emit;
pub mod functions;
pub mod ir;
pub mod names;
mod python;
mod x86;

use std::collections::HashSet;

use crate::binary::BinaryImage;
use crate::detect::{detect_compiler, CompilerInfo, Language};
use crate::diag::Sink;
use crate::error::{Error, Result};
use crate::{detail, diag};

use functions::FunctionSpan;
use ir::{Function, FunctionClass};

/// Options controlling how much of a binary is reconstructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecompileOptions {
    /// Maximum number of functions to emit.
    pub max_functions: u32,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self { max_functions: 256 }
    }
}

impl DecompileOptions {
    /// Create options with the given function cap (at least 1).
    #[must_use]
    pub fn new(max_functions: u32) -> Self {
        Self {
            max_functions: max_functions.max(1),
        }
    }
}

/// Counters describing a decompilation run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecompileStats {
    /// Functions discovered in the binary.
    pub functions_recovered: usize,
    /// Functions included in the generated source.
    pub functions_emitted: usize,
    /// Runtime/boilerplate functions skipped.
    pub runtime_skipped: usize,
    /// User or entry functions skipped (duplicates, secondary entries, or the emission cap).
    pub user_skipped: usize,
    /// Machine instructions lifted for emitted functions.
    pub instructions: usize,
}

/// Result of decompiling a binary into source text.
#[derive(Debug, Clone)]
pub struct DecompileOutput {
    /// Reconstructed source code.
    pub source: String,
    /// Suggested output file name (input stem plus language extension).
    pub file_name: String,
    /// Language the source is written in.
    pub language: Language,
    /// Counters for diagnostics.
    pub stats: DecompileStats,
}

impl DecompileOutput {
    /// Extension of the generated source.
    #[must_use]
    pub fn extension(&self) -> &'static str {
        self.language.extension()
    }
}

/// Suggest `<input-stem>.<ext>` for the reconstructed source file.
#[must_use]
pub fn suggested_file_name(image: &BinaryImage, language: Language) -> String {
    let stem = image
        .path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| "decompiled".to_owned());
    format!("{stem}.{}", language.extension())
}

/// Decompile `image` into a source file for `language`.
pub fn decompile(
    image: &BinaryImage,
    language: Language,
    options: &DecompileOptions,
    sink: &dyn Sink,
) -> Result<DecompileOutput> {
    let compiler = detect_compiler(image, language);
    let section_count = image.sections.len();
    let executable_count = image.executable_sections().count();
    diag!(
        sink,
        "sections analyzed: {section_count} total, {executable_count} executable"
    );
    for section in &image.sections {
        if section.executable {
            detail!(
                sink,
                "section {} at 0x{:x}: {} bytes ({} strings)",
                section.name,
                section.address,
                section.data.len(),
                image
                    .strings
                    .iter()
                    .filter(|s| section.contains_address(s.address))
                    .count()
            );
        }
    }

    let file_name = suggested_file_name(image, language);
    if language == Language::Python {
        return decompile_python(image, compiler.as_ref(), options, sink, file_name);
    }

    decompile_native(image, language, compiler.as_ref(), options, sink, file_name)
}

fn decompile_python(
    image: &BinaryImage,
    compiler: Option<&CompilerInfo>,
    _options: &DecompileOptions,
    sink: &dyn Sink,
    file_name: String,
) -> Result<DecompileOutput> {
    let kind = if image.pyc_info.is_some() {
        "CPython bytecode"
    } else {
        "frozen Python application"
    };
    diag!(sink, "decompilation progress: reconstructing {kind} source");
    let entry_name = python_entry_symbol(image);
    let source = python::emit_python(image, compiler, entry_name.as_deref());
    if source.trim().is_empty() {
        return Err(Error::Decompile(
            "Python reconstruction produced no source".to_owned(),
        ));
    }
    let stats = DecompileStats {
        functions_recovered: usize::from(entry_name.is_some()),
        functions_emitted: 1,
        runtime_skipped: 0,
        user_skipped: 0,
        instructions: 0,
    };
    diag!(
        sink,
        "decompilation progress: reconstructed {} lines of Python",
        source.lines().count()
    );
    Ok(DecompileOutput {
        source,
        file_name,
        language: Language::Python,
        stats,
    })
}

fn python_entry_symbol(image: &BinaryImage) -> Option<String> {
    image
        .symbols
        .iter()
        .find(|symbol| {
            matches!(
                symbol.name.as_str(),
                "main" | "wmain" | "Py_Main" | "PyRun_SimpleStringFlags" | "PyInstaller"
            )
        })
        .map(|symbol| symbol.name.clone())
}

#[derive(Clone, Copy)]
enum NativeLanguage {
    C,
    Cpp,
    Rust,
    Go,
}

fn decompile_native(
    image: &BinaryImage,
    language: Language,
    compiler: Option<&CompilerInfo>,
    options: &DecompileOptions,
    sink: &dyn Sink,
    file_name: String,
) -> Result<DecompileOutput> {
    let native_language = match language {
        Language::C => NativeLanguage::C,
        Language::Cpp => NativeLanguage::Cpp,
        Language::Rust => NativeLanguage::Rust,
        Language::Go => NativeLanguage::Go,
        Language::Python => {
            return Err(Error::Decompile(
                "Python sources are emitted by the bytecode/frozen pipeline".to_owned(),
            ));
        }
    };
    let (spans, resolver) = functions::recover(image, language);
    diag!(
        sink,
        "decompilation progress: recovered {} candidate functions",
        spans.len()
    );

    let mut stats = DecompileStats {
        functions_recovered: spans.len(),
        ..DecompileStats::default()
    };

    let mut user_spans: Vec<&FunctionSpan> = Vec::new();
    let mut entry_candidates: Vec<&FunctionSpan> = Vec::new();
    let limit = usize::try_from(options.max_functions)
        .unwrap_or(usize::MAX)
        .max(1);

    for span in &spans {
        if resolver.thunks.contains_key(&span.start) {
            stats.runtime_skipped += 1;
            detail!(
                sink,
                "skipping import thunk {} at 0x{:x}",
                span.name,
                span.start
            );
            continue;
        }
        if span.class == FunctionClass::Runtime {
            stats.runtime_skipped += 1;
            detail!(sink, "skipping runtime function {} at 0x{:x}", span.name, span.start);
            continue;
        }
        if span.class == FunctionClass::Entry || span.is_entry {
            entry_candidates.push(span);
        } else {
            user_spans.push(span);
        }
    }

    // Prefer a symbol named `main`/`main.main` over the raw ELF entry stub;
    // only one entry point is emitted, avoiding duplicate `main` definitions.
    entry_candidates.sort_by_key(|span| (span.class != FunctionClass::Entry, !span.is_entry));
    let mut selected: Vec<&FunctionSpan> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut entry_iter = entry_candidates.into_iter();
    if let Some(entry) = entry_iter.next() {
        seen_names.insert(entry.name.clone());
        selected.push(entry);
    }
    for span in entry_iter {
        // Secondary entries are user/entry functions, not runtime boilerplate.
        stats.user_skipped += 1;
        detail!(
            sink,
            "skipping secondary entry function {} at 0x{:x}",
            span.name,
            span.start
        );
    }
    for span in user_spans {
        if seen_names.contains(&span.name) {
            // Duplicate user definitions are not runtime functions either.
            stats.user_skipped += 1;
            detail!(
                sink,
                "skipping duplicate definition {} at 0x{:x}",
                span.name,
                span.start
            );
            continue;
        }
        if selected.len() < limit {
            seen_names.insert(span.name.clone());
            selected.push(span);
        } else {
            stats.user_skipped += 1;
        }
    }

    if selected.is_empty() {
        return Err(Error::Decompile(format!(
            "no recoverable {} functions were found in the executable sections",
            language.display_name()
        )));
    }

    let total = selected.len();
    let entry_address = selected.first().map(|span| span.start);
    let mut functions: Vec<Function> = Vec::with_capacity(total);
    for (index, span) in selected.iter().enumerate() {
        let mut function = if image.arch.is_x86() {
            x86::lift_function(image, span, &resolver)
        } else {
            unsupported_arch_function(span, image.arch.name())
        };
        // Carry the resolved entry-point identity into classification.
        if Some(span.start) == entry_address && function.name == "entry" && language == Language::Go
        {
            function.name = "main.main".to_owned();
            function.class = FunctionClass::Entry;
        }
        stats.instructions += function.instruction_count;
        detail!(
            sink,
            "decompilation progress: lifted {}/{} {} (0x{:x}, {} bytes, {} instructions, {} statements)",
            index + 1,
            total,
            function.name,
            function.address,
            function.size,
            function.instruction_count,
            function.statements.len()
        );
        functions.push(function);
    }
    stats.functions_emitted = functions.len();

    let source = match native_language {
        NativeLanguage::C => emit::c::emit(image, &functions, &resolver, compiler),
        NativeLanguage::Cpp => emit::cpp::emit(image, &functions, &resolver, compiler),
        NativeLanguage::Rust => emit::rust::emit(image, &functions, &resolver, compiler),
        NativeLanguage::Go => emit::go::emit(
            image,
            &functions,
            &resolver,
            compiler,
            stats.runtime_skipped,
        ),
    };

    if source.trim().is_empty() {
        return Err(Error::Decompile(format!(
            "{} emitter produced no output",
            language.display_name()
        )));
    }

    diag!(
        sink,
        "decompilation progress: emitted {} of {} functions ({} instructions, {} lines)",
        stats.functions_emitted,
        stats.functions_recovered,
        stats.instructions,
        source.lines().count()
    );

    Ok(DecompileOutput {
        source,
        file_name,
        language,
        stats,
    })
}

fn unsupported_arch_function(span: &FunctionSpan, arch: &str) -> Function {
    Function {
        address: span.start,
        size: span.end.saturating_sub(span.start),
        name: span.name.clone(),
        raw_name: span.raw_name.clone(),
        class: span.class,
        params: 0,
        returns_value: false,
        statements: vec![ir::Stmt::Comment(format!(
            "function body for {arch} is not lifted; entry at 0x{:x}",
            span.start
        ))],
        instruction_count: 0,
        call_targets: Vec::new(),
        string_refs: Vec::new(),
        notes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{Architecture, BinaryFormat, SectionInfo, SymbolInfo};
    use crate::diag::Silent;

    #[test]
    fn secondary_entry_is_not_counted_as_runtime() {
        let image = BinaryImage {
            path: "synthetic".into(),
            format: BinaryFormat::Elf,
            arch: Architecture::X86_64,
            bits: 64,
            little_endian: true,
            entry_point: 0x1000,
            image_base: 0,
            sections: vec![SectionInfo {
                name: ".text".to_owned(),
                address: 0x1000,
                size: 0x11,
                file_offset: Some(0),
                data: vec![0xc3; 0x11],
                executable: true,
                writable: false,
            }],
            symbols: vec![SymbolInfo {
                name: "main".to_owned(),
                address: 0x1010,
                size: 1,
                is_function: true,
                is_global: true,
            }],
            imports: Vec::new(),
            libraries: Vec::new(),
            strings: Vec::new(),
            go_buildinfo: None,
            rich_header: None,
            pyc_info: None,
            warnings: Vec::new(),
            raw: Vec::new(),
        };
        let output = decompile(
            &image,
            Language::C,
            &DecompileOptions::default(),
            &Silent,
        )
        .unwrap();
        assert_eq!(output.stats.functions_recovered, 2);
        assert_eq!(output.stats.functions_emitted, 1);
        assert_eq!(output.stats.runtime_skipped, 0);
        assert_eq!(output.stats.user_skipped, 1);
    }
}
