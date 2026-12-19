//! Error types used across `nocs`.
//!
//! The library exposes a single [`enum@Error`] type so callers (and the CLI)
//! can render actionable messages without losing the underlying cause.

use std::path::PathBuf;

/// Errors that can occur while analyzing or decompiling a binary.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The input file could not be read.
    #[error("failed to read input '{path}': {source}")]
    ReadInput {
        /// Path that was read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The input path exists but is not a regular file.
    #[error("input path is not a regular file: {0}")]
    NotAFile(PathBuf),

    /// The input file is empty.
    #[error("input file is empty: {0}")]
    EmptyInput(PathBuf),

    /// The file is not a binary format that `nocs` understands.
    #[error("unsupported or unrecognized binary format: {0}")]
    UnsupportedFormat(PathBuf),

    /// The file looks like a known format but is truncated or corrupt.
    #[error("binary is truncated or malformed: {0}")]
    MalformedBinary(String),

    /// The format was parsed, but no source language could be identified.
    #[error(
        "could not detect the source language (best guess: {best}, confidence {confidence:.2}); \
         pass --language to override detection"
    )]
    DetectionFailed {
        /// Best-scoring language, for the error message.
        best: String,
        /// Confidence of the best-scoring language, in the range `0.0..=1.0`.
        confidence: f32,
    },

    /// Language was detected, but decompilation failed.
    #[error("decompilation failed: {0}")]
    Decompile(String),

    /// The output path could not be written.
    #[error("failed to write output '{path}': {source}")]
    WriteOutput {
        /// Destination that failed.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The requested output path is not usable.
    #[error("invalid output path: {0}")]
    InvalidOutputPath(String),

    /// A language override was not recognized.
    #[error("unknown language '{0}' (expected one of: c, cpp, rust, go, python)")]
    UnknownLanguage(String),
}

/// Convenience alias for results produced by this crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_failure_message_is_actionable() {
        let err = Error::DetectionFailed {
            best: "C".to_owned(),
            confidence: 0.21,
        };
        let message = err.to_string();
        assert!(message.contains("could not detect the source language"));
        assert!(message.contains("--language"));
    }

    #[test]
    fn read_error_keeps_path_and_cause() {
        let err = Error::ReadInput {
            path: PathBuf::from("missing.bin"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "not found"),
        };
        let message = err.to_string();
        assert!(message.contains("missing.bin"));
        assert!(message.contains("not found"));
    }
}
