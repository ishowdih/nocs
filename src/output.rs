//! Output destination handling for reconstructed source.
//!
//! By default the source is written to stdout. With `-o PATH`, a new file is
//! written; if `PATH` is an existing directory, the suggested file name is
//! created inside it, and an extensionless file target receives the detected
//! language's extension. All I/O failures become structured [`Error`] values
//! so the CLI can report them and exit non-zero.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Resolve the user's `-o` argument to a concrete file path.
///
/// Returns `Ok(None)` when output goes to stdout. An existing directory gets
/// `suggested_name` appended. An extensionless file path such as `-o out`
/// gets the extension from `suggested_name` (for example `out.c` or `out.cpp`),
/// while a path with an explicit extension is kept as-is. Paths that are
/// unusable (empty, a directory clash, or inaccessible metadata) are rejected.
pub fn resolve_output_path(
    output: Option<&Path>,
    suggested_name: &str,
) -> Result<Option<PathBuf>> {
    let Some(path) = output else {
        return Ok(None);
    };
    if path.as_os_str().is_empty() {
        return Err(Error::InvalidOutputPath(
            "output path must not be empty".to_owned(),
        ));
    }
    let text = path.to_string_lossy();
    if text.ends_with('/') || text.ends_with('\\') {
        let mut directory = path.to_path_buf();
        // Keep the directory path intact for diagnostics, then append the
        // suggested file name for a non-existent trailing-separator path.
        if !directory.is_dir() {
            directory.push(suggested_name);
            return if directory.parent().is_some_and(Path::is_dir) {
                Ok(Some(directory))
            } else {
                Err(Error::InvalidOutputPath(format!(
                    "output directory '{}' does not exist",
                    path.display()
                )))
            };
        }
        let candidate = directory.join(suggested_name);
        if candidate.is_dir() {
            return Err(Error::InvalidOutputPath(format!(
                "output file '{}' is a directory",
                candidate.display()
            )));
        }
        return Ok(Some(candidate));
    }

    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            let candidate = path.join(suggested_name);
            if candidate.is_dir() {
                return Err(Error::InvalidOutputPath(format!(
                    "output file '{}' is a directory",
                    candidate.display()
                )));
            }
            Ok(Some(candidate))
        }
        Ok(_) => Ok(Some(apply_inferred_extension(path, suggested_name))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(Some(apply_inferred_extension(path, suggested_name)))
        }
        Err(err) => Err(Error::InvalidOutputPath(format!(
            "cannot access output path '{}': {err}",
            path.display()
        ))),
    }
}

/// Add the language extension when the requested output has no extension.
fn apply_inferred_extension(path: &Path, suggested_name: &str) -> PathBuf {
    let has_extension = path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| !ext.is_empty());
    if has_extension {
        return path.to_path_buf();
    }
    let Some(extension) = Path::new(suggested_name)
        .extension()
        .and_then(OsStr::to_str)
        .filter(|ext| !ext.is_empty())
    else {
        return path.to_path_buf();
    };
    path.with_extension(extension)
}

/// Write reconstructed source to stdout or to a resolved file path.
pub fn write_output(source: &str, destination: Option<&Path>) -> Result<()> {
    match destination {
        None => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            lock.write_all(source.as_bytes())
                .and_then(|()| lock.flush())
                .map_err(|source| Error::WriteOutput {
                    path: PathBuf::from("<stdout>"),
                    source,
                })
        }
        Some(path) => {
            if path.is_dir() {
                return Err(Error::InvalidOutputPath(format!(
                    "output path '{}' is a directory; pass a file path or an existing directory",
                    path.display()
                )));
            }
            std::fs::write(path, source.as_bytes()).map_err(|source| Error::WriteOutput {
                path: path.to_path_buf(),
                source,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdout_resolution_is_none() {
        assert_eq!(resolve_output_path(None, "prog.c").unwrap(), None);
    }

    #[test]
    fn directory_output_gets_suggested_name() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = resolve_output_path(Some(dir.path()), "hello.c")
            .unwrap()
            .unwrap();
        assert_eq!(resolved, dir.path().join("hello.c"));
    }

    #[test]
    fn file_output_is_used_as_is() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("custom-name.c");
        let resolved = resolve_output_path(Some(&target), "hello.c").unwrap().unwrap();
        assert_eq!(resolved, target);
    }

    #[test]
    fn extensionless_file_output_gets_suggested_extension() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out");
        let resolved = resolve_output_path(Some(&target), "hello.cpp")
            .unwrap()
            .unwrap();
        assert_eq!(resolved, dir.path().join("out.cpp"));
    }

    #[test]
    fn writes_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out.c");
        write_output("int main(void) { return 0; }\n", Some(&target)).unwrap();
        let text = std::fs::read_to_string(&target).unwrap();
        assert!(text.contains("int main"));
    }

    #[test]
    fn empty_output_path_is_rejected() {
        let err = resolve_output_path(Some(Path::new("")), "x.c").unwrap_err();
        assert!(matches!(err, Error::InvalidOutputPath(_)));
    }

    #[test]
    fn directory_target_clash_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("hello.c");
        std::fs::create_dir(&nested).unwrap();
        let err = resolve_output_path(Some(dir.path()), "hello.c").unwrap_err();
        assert!(matches!(err, Error::InvalidOutputPath(_)));
    }
}
