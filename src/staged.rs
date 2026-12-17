//! Replacing a file atomically: the new contents are written to a temporary
//! file next to it, then renamed over it, so an interrupted or failed write
//! leaves the old file whole.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

/// New contents for a file, written to disk but not in place yet: dropping
/// it removes the temporary file and leaves the target as it was.
#[derive(Debug)]
pub struct Staged {
    file: NamedTempFile,
    target: PathBuf,
}

impl Staged {
    /// Writes `contents` to a temporary file in the directory of `path`'s
    /// target (a symlink is followed, so [`Staged::commit`] replaces the
    /// file it points to, not the link), with the target's permissions.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when `path` does not resolve to a file, or the
    /// temporary file cannot be created or written.
    pub fn new(path: &Path, contents: &str) -> io::Result<Self> {
        let target = fs::canonicalize(path)?;
        let dir = target.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory")
        })?;
        let mut file = NamedTempFile::new_in(dir)?;
        file.as_file()
            .set_permissions(fs::metadata(&target)?.permissions())?;
        file.write_all(contents.as_bytes())?;
        file.as_file().sync_all()?;
        Ok(Self { file, target })
    }

    /// Renames the temporary file over the target.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of the rename; the target is then unchanged.
    pub fn commit(self) -> io::Result<()> {
        self.file
            .persist(&self.target)
            .map(drop)
            .map_err(|err| err.error)
    }
}

#[cfg(test)]
#[path = "staged_test.rs"]
mod tests;
