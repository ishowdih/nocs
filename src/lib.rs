//! `nocs` - no closed source.
//!
//! A safe-Rust binary analyzer and best-effort decompiler. It loads an
//! executable, detects the language it was written in from structural
//! metadata, fingerprints the compiler/toolchain, and reconstructs readable
//! source code in that language.

#![forbid(unsafe_code)]

pub mod binary;
pub mod cli;
pub mod decompile;
pub mod detect;
pub mod diag;
pub mod error;
pub mod output;

use anyhow::Context as _;

use binary::BinaryImage;
use decompile::{decompile, DecompileOptions};
use detect::{detect, detect_compiler, Language};
use diag::Reporter;
use output::{resolve_output_path, write_output};

pub use cli::Cli;
pub use detect::{DetectionResult, Language as DetectedLanguage};
pub use error::{Error, Result};

/// Run the full detect-then-decompile pipeline for parsed CLI arguments.
///
/// Verbose diagnostics go to stderr through a [`Reporter`]; the reconstructed
/// source is written to stdout unless `-o` selects a file. Errors include
/// actionable context and are returned for `main` to print and turn into a
/// non-zero exit status.
pub fn run(cli: &Cli) -> anyhow::Result<()> {
    let reporter = Reporter::new(cli.verbose);

    diag!(reporter, "loading binary: {}", cli.binary.display());
    let image = BinaryImage::load(&cli.binary)
        .with_context(|| format!("failed to load binary '{}'", cli.binary.display()))?;

    diag!(
        reporter,
        "binary format: {}, architecture: {} ({} bits), entry: 0x{:x}",
        image.format.name(),
        image.arch.name(),
        image.bits,
        image.entry_point
    );
    detail!(
        reporter,
        "metadata: {} sections, {} symbols, {} imports, {} strings, {} libraries",
        image.sections.len(),
        image.symbols.len(),
        image.imports.len(),
        image.strings.len(),
        image.libraries.len()
    );
    for warning in &image.warnings {
        detail!(reporter, "parser warning: {warning}");
    }

    let detection = detect(&image);
    let language = choose_language(cli, &detection, &reporter)?;

    if let Some(score) = detection.runner_up() {
        detail!(
            reporter,
            "runner-up language: {} (confidence: {:.2})",
            score.language.display_name(),
            score.confidence
        );
    }
    for evidence in &detection.evidence {
        detail!(
            reporter,
            "evidence: {} ({:.2}) - {}",
            evidence.signal,
            evidence.strength,
            evidence.description
        );
    }

    let compiler = detect_compiler(&image, language);
    match &compiler {
        Some(info) => diag!(reporter, "compiler/toolchain: {}", info.summary()),
        None => diag!(reporter, "compiler/toolchain: unknown (no fingerprint matched)"),
    }

    let options = DecompileOptions::new(cli.max_functions);
    let output = decompile(&image, language, &options, &reporter)
        .with_context(|| format!("failed to decompile '{}'", cli.binary.display()))?;

    detail!(
        reporter,
        "reconstruction stats: {} recovered, {} emitted, {} runtime skipped, {} user/entry skipped, {} instructions",
        output.stats.functions_recovered,
        output.stats.functions_emitted,
        output.stats.runtime_skipped,
        output.stats.user_skipped,
        output.stats.instructions
    );

    let destination = resolve_output_path(cli.output.as_deref(), &output.file_name)?;
    match &destination {
        Some(path) => diag!(
            reporter,
            "writing reconstructed {} source ({} bytes) to {}",
            language.display_name(),
            output.source.len(),
            path.display()
        ),
        None => diag!(
            reporter,
            "writing reconstructed {} source ({} bytes) to stdout",
            language.display_name(),
            output.source.len()
        ),
    }
    write_output(&output.source, destination.as_deref())?;
    diag!(reporter, "decompilation complete");
    Ok(())
}

fn choose_language(
    cli: &Cli,
    detection: &DetectionResult,
    reporter: &Reporter,
) -> anyhow::Result<Language> {
    let best = detection
        .best_guess()
        .map(|score| score.language.display_name())
        .unwrap_or("unknown");

    if let Some(override_language) = cli.language_override() {
        diag!(
            reporter,
            "detected language: {best} (confidence: {:.2})",
            detection.confidence
        );
        diag!(
            reporter,
            "language override: {} (using --language)",
            override_language.display_name()
        );
        return Ok(override_language);
    }

    match detection.language {
        Some(language) => {
            diag!(
                reporter,
                "detected language: {} (confidence: {:.2})",
                language.display_name(),
                detection.confidence
            );
            Ok(language)
        }
        None => {
            diag!(
                reporter,
                "detected language: {best} (confidence: {:.2})",
                detection.confidence
            );
            Err(Error::DetectionFailed {
                best: best.to_owned(),
                confidence: detection.confidence,
            }
            .into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_language_alias_matches_detector() {
        let _: DetectedLanguage = Language::C;
        let _: Option<fn(DetectionResult) -> Option<Language>> =
            Some(|result| result.language);
    }
}
