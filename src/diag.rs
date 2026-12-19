//! Verbose diagnostics reporting.
//!
//! Diagnostics are only emitted when the user passes `-v`/`--verbose`, and
//! they always go to stderr so stdout stays machine-friendly (the reconstructed
//! source by default). `-v` prints one line per stage; `-vv` adds detail such
//! as detection evidence and per-function progress.

use std::fmt;

/// Destination for verbose diagnostics.
pub trait Sink {
    /// Emit a message when verbosity is at least 1.
    fn info(&self, args: fmt::Arguments<'_>);

    /// Emit a message when verbosity is at least 2.
    fn detail(&self, args: fmt::Arguments<'_>);
}

/// A [`Sink`] writing `[nocs] ...` lines to stderr.
#[derive(Debug, Clone, Copy, Default)]
pub struct Reporter {
    verbosity: u8,
}

impl Reporter {
    /// Create a reporter for the given verbosity level.
    #[must_use]
    pub fn new(verbosity: u8) -> Self {
        Self { verbosity }
    }

    /// A reporter that never writes anything.
    #[must_use]
    pub fn quiet() -> Self {
        Self { verbosity: 0 }
    }

    /// The configured verbosity.
    #[must_use]
    pub fn verbosity(self) -> u8 {
        self.verbosity
    }

    /// Whether stage-level diagnostics are enabled.
    #[must_use]
    pub fn is_verbose(self) -> bool {
        self.verbosity >= 1
    }

    /// Emit a stage-level diagnostic.
    pub fn info(&self, args: fmt::Arguments<'_>) {
        if self.verbosity >= 1 {
            eprintln!("[nocs] {args}");
        }
    }

    /// Emit a detailed diagnostic (`-vv`).
    pub fn detail(&self, args: fmt::Arguments<'_>) {
        if self.verbosity >= 2 {
            eprintln!("[nocs]   {args}");
        }
    }
}

impl Sink for Reporter {
    fn info(&self, args: fmt::Arguments<'_>) {
        Self::info(self, args);
    }

    fn detail(&self, args: fmt::Arguments<'_>) {
        Self::detail(self, args);
    }
}

/// A sink that discards all messages. Useful in tests and library use.
#[derive(Debug, Clone, Copy, Default)]
pub struct Silent;

impl Sink for Silent {
    fn info(&self, _args: fmt::Arguments<'_>) {}

    fn detail(&self, _args: fmt::Arguments<'_>) {}
}

/// Write a stage-level diagnostic, e.g. `diag!(rep, "detected language: {}", lang)`.
#[macro_export]
macro_rules! diag {
    ($sink:expr, $($arg:tt)*) => {
        $sink.info(format_args!($($arg)*))
    };
}

/// Write a detailed diagnostic (`-vv`), e.g. `detail!(rep, "evidence: {}", e)`.
#[macro_export]
macro_rules! detail {
    ($sink:expr, $($arg:tt)*) => {
        $sink.detail(format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbosity_levels() {
        let quiet = Reporter::quiet();
        assert_eq!(quiet.verbosity(), 0);
        assert!(!quiet.is_verbose());

        let verbose = Reporter::new(2);
        assert_eq!(verbose.verbosity(), 2);
        assert!(verbose.is_verbose());
    }
}
