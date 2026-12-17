use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use super::Staged;

/// A mode other than the default of a new file, so copying it shows.
const MODE: u32 = 0o640;
/// Bits of a file mode that hold its permissions.
const PERMISSION_BITS: u32 = 0o777;

/// The names of the entries of `dir`, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn commit_replaces_the_contents_and_keeps_the_permissions() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("vars.yml");
    fs::write(&path, "old\n").expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(MODE)).expect("chmod");

    Staged::new(&path, "new\n")
        .expect("staged")
        .commit()
        .expect("committed");

    assert_eq!(fs::read_to_string(&path).expect("read"), "new\n");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode();
    assert_eq!(mode & PERMISSION_BITS, MODE);
    assert_eq!(entries(dir.path()), ["vars.yml"]);
}

#[test]
fn dropping_a_staged_file_leaves_the_target_and_no_temporary_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("vars.yml");
    fs::write(&path, "old\n").expect("write");

    drop(Staged::new(&path, "new\n").expect("staged"));

    assert_eq!(fs::read_to_string(&path).expect("read"), "old\n");
    assert_eq!(entries(dir.path()), ["vars.yml"]);
}

#[test]
fn commit_through_a_symlink_replaces_its_target_and_keeps_the_link() {
    let dir = tempfile::tempdir().expect("temp dir");
    let real = dir.path().join("real.yml");
    let link = dir.path().join("link.yml");
    fs::write(&real, "old\n").expect("write");
    symlink(&real, &link).expect("symlink");

    Staged::new(&link, "new\n")
        .expect("staged")
        .commit()
        .expect("committed");

    assert_eq!(fs::read_to_string(&real).expect("read"), "new\n");
    assert!(
        fs::symlink_metadata(&link)
            .expect("link")
            .file_type()
            .is_symlink()
    );
    assert_eq!(entries(dir.path()), ["link.yml", "real.yml"]);
}

#[test]
fn a_missing_target_is_not_found() {
    let dir = tempfile::tempdir().expect("temp dir");

    let err = Staged::new(&dir.path().join("missing.yml"), "new\n").expect_err("missing");

    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(entries(dir.path()), Vec::<String>::new());
}
