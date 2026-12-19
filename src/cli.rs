//! Command-line interface definition.
//!
//! `nocs <BINARY> [-v] [-o PATH] [--language LANG] [--max-functions N]`

use std::path::PathBuf;

use clap::{ArgAction, Parser, ValueEnum};

use crate::detect::Language;

/// Decompile a binary back into readable source code.
///
/// `nocs` inspects a binary (ELF, PE/COFF, or Mach-O), identifies the language
/// it was compiled from, and reconstructs a best-effort source file in that
/// language. By default the source is written to stdout; use `-o` to write it
/// to a file.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "nocs",
    version,
    about = "Detect a binary's source language and decompile it back into source code",
    long_about = None,
    after_help = "Examples:\n  \
        nocs ./hello\n  \
        nocs ./hello -v -o hello.c\n  \
        nocs ./game.exe --language cpp -vv"
)]
pub struct Cli {
    /// Binary to analyze and decompile.
    #[arg(value_name = "BINARY")]
    pub binary: PathBuf,

    /// Print diagnostics to stderr (use twice for detailed evidence).
    #[arg(short, long, action = ArgAction::Count, value_name = "LEVEL")]
    pub verbose: u8,

    /// Write reconstructed source to PATH instead of stdout.
    ///
    /// If PATH is an existing directory, a file named after the input binary
    /// (with the detected language's extension) is created inside it.
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Override the detected source language.
    #[arg(long, value_name = "LANG", value_enum)]
    pub language: Option<LanguageArg>,

    /// Maximum number of recovered functions to emit.
    #[arg(
        long,
        value_name = "N",
        default_value_t = 256,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub max_functions: u32,
}

impl Cli {
    /// Convert the CLI language override into a [`Language`].
    #[must_use]
    pub fn language_override(&self) -> Option<Language> {
        self.language.map(LanguageArg::language)
    }
}

/// Value accepted by `--language`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LanguageArg {
    /// C
    C,
    /// C++
    #[value(alias = "c++", alias = "cxx")]
    Cpp,
    /// Rust
    Rust,
    /// Go
    Go,
    /// Python (frozen binaries and bytecode)
    #[value(alias = "py")]
    Python,
}

impl LanguageArg {
    /// Map to the library's language enum.
    #[must_use]
    pub fn language(self) -> Language {
        match self {
            Self::C => Language::C,
            Self::Cpp => Language::Cpp,
            Self::Rust => Language::Rust,
            Self::Go => Language::Go,
            Self::Python => Language::Python,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_and_long_verbose_are_equivalent() {
        let short = Cli::try_parse_from(["nocs", "bin", "-v"]).unwrap();
        let long = Cli::try_parse_from(["nocs", "bin", "--verbose"]).unwrap();
        assert_eq!(short.verbose, 1);
        assert_eq!(long.verbose, 1);
    }

    #[test]
    fn repeated_verbose_increases_level() {
        let cli = Cli::try_parse_from(["nocs", "bin", "-vv"]).unwrap();
        assert_eq!(cli.verbose, 2);
    }

    #[test]
    fn binary_argument_is_required() {
        assert!(Cli::try_parse_from(["nocs"]).is_err());
    }

    #[test]
    fn language_aliases_work() {
        let cpp = Cli::try_parse_from(["nocs", "bin", "--language", "c++"]).unwrap();
        assert_eq!(cpp.language_override(), Some(Language::Cpp));

        let py = Cli::try_parse_from(["nocs", "bin", "--language", "py"]).unwrap();
        assert_eq!(py.language_override(), Some(Language::Python));
    }

    #[test]
    fn output_flag_accepts_path() {
        let cli = Cli::try_parse_from(["nocs", "bin", "-o", "out.c"]).unwrap();
        assert_eq!(cli.output.as_deref(), Some(std::path::Path::new("out.c")));
    }

    #[test]
    fn max_functions_rejects_zero() {
        assert!(Cli::try_parse_from(["nocs", "bin", "--max-functions", "0"]).is_err());
    }
}
