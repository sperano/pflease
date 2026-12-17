use std::io::{self, BufReader, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::{
    LeaseRef, Mode, NEXT_STEPS, ParseLeaseRefError, PromoteError, Request, mapping, run, select,
};
use crate::source::FakeSource;
use crate::vars::{StaticMap, VarsError};
use crate::{Lease, LeaseState, MacAddr};

/// A vars file with one mapping on `opt1`.
const VARS: &str = "pfsense_dhcp_static_maps:\n  opt1:\n    - {hostname: alpha, mac: \"02:00:00:00:00:01\", ip: 10.0.0.1}\n";
/// [`VARS`] once `beta`'s lease is promoted.
const PROMOTED: &str = "pfsense_dhcp_static_maps:\n  opt1:\n    - {hostname: alpha, mac: \"02:00:00:00:00:01\", ip: 10.0.0.1}\n    - hostname: beta\n      mac: \"02:00:00:00:00:02\"\n      ip: 10.0.0.2\n";
/// The diff from [`VARS`] to [`PROMOTED`], after its header.
const HUNK: &str = "@@ -1,3 +1,6 @@\n pfsense_dhcp_static_maps:\n   opt1:\n     - {hostname: alpha, mac: \"02:00:00:00:00:01\", ip: 10.0.0.1}\n+    - hostname: beta\n+      mac: \"02:00:00:00:00:02\"\n+      ip: 10.0.0.2\n";

fn mac(last: u8) -> MacAddr {
    MacAddr::new([0x02, 0, 0, 0, 0, last])
}

/// A lease for `10.0.0.<last>` from the MAC ending in `mac_last`.
fn lease(last: u8, mac_last: u8, hostname: Option<&str>, state: LeaseState) -> Lease {
    Lease {
        ip: Ipv4Addr::new(10, 0, 0, last),
        mac: mac(mac_last),
        hostname: hostname.map(str::to_owned),
        start: None,
        end: None,
        state,
        interface: Some("opt1".into()),
    }
}

fn request(lease: LeaseRef) -> Request {
    Request {
        lease,
        hostname: None,
        ip: None,
        interface: None,
        descr: None,
    }
}

fn beta() -> Request {
    request(LeaseRef::Ip(Ipv4Addr::new(10, 0, 0, 2)))
}

fn source() -> FakeSource {
    FakeSource::Leases(vec![
        lease(1, 1, Some("alpha"), LeaseState::Active),
        lease(2, 2, Some("beta"), LeaseState::Active),
        lease(3, 1, Some("alpha"), LeaseState::Free),
        lease(4, 4, Some("dup"), LeaseState::Active),
        lease(5, 4, Some("dup"), LeaseState::Active),
    ])
}

/// A temp dir holding `pfsense.yml` with `text`.
fn vars_file(text: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("pfsense.yml");
    std::fs::write(&path, text).expect("write vars");
    (dir, path)
}

/// Runs `promote` on `path` with `answer` as the user's input; returns
/// what it printed.
fn promote(
    request: &Request,
    path: &Path,
    mode: Mode,
    answer: &str,
) -> Result<String, PromoteError> {
    let mut out = Vec::new();
    run(
        &source(),
        request,
        path,
        mode,
        &mut answer.as_bytes(),
        &mut out,
    )?;
    Ok(String::from_utf8(out).expect("UTF-8 output"))
}

fn header(path: &Path) -> String {
    format!("--- {0}\n+++ {0}\n", path.display())
}

fn contents(path: &Path) -> String {
    std::fs::read_to_string(path).expect("read vars")
}

#[test]
fn yes_writes_the_mapping_and_prints_the_diff_and_next_steps() {
    let (_dir, path) = vars_file(VARS);

    let output = promote(&beta(), &path, Mode::Yes, "").expect("promoted");

    assert_eq!(
        output,
        format!(
            "{}{HUNK}Wrote {}. {NEXT_STEPS}\n",
            header(&path),
            path.display()
        )
    );
    assert_eq!(contents(&path), PROMOTED);
}

#[test]
fn next_steps_name_the_ansible_recipe() {
    assert!(NEXT_STEPS.contains("`just pfsense-dhcp`"), "{NEXT_STEPS}");
}

#[test]
fn confirm_writes_on_y_or_yes_ignoring_case() {
    for answer in ["y\n", " YES\n"] {
        let (_dir, path) = vars_file(VARS);

        let output = promote(&beta(), &path, Mode::Confirm, answer).expect("promoted");

        let name = path.display();
        assert_eq!(
            output,
            format!(
                "{}{HUNK}Write {name}? [y/N] Wrote {name}. {NEXT_STEPS}\n",
                header(&path)
            ),
            "{answer:?}"
        );
        assert_eq!(contents(&path), PROMOTED, "{answer:?}");
    }
}

#[test]
fn confirm_leaves_the_file_on_any_other_answer() {
    for answer in ["\n", "n\n", "yess\n", ""] {
        let (_dir, path) = vars_file(VARS);

        let output = promote(&beta(), &path, Mode::Confirm, answer).expect("declined");

        let name = path.display();
        assert_eq!(
            output,
            format!(
                "{}{HUNK}Write {name}? [y/N] {name} not written.\n",
                header(&path)
            ),
            "answer {answer:?}"
        );
        assert_eq!(contents(&path), VARS, "answer {answer:?}");
    }
}

#[test]
fn dry_run_prints_the_diff_only() {
    let (_dir, path) = vars_file(VARS);

    let output = promote(&beta(), &path, Mode::DryRun, "y\n").expect("dry run");

    assert_eq!(
        output,
        format!("{}{HUNK}{} not written.\n", header(&path), path.display())
    );
    assert_eq!(contents(&path), VARS);
}

#[test]
fn an_existing_identical_mapping_writes_nothing() {
    let (_dir, path) = vars_file(VARS);
    let alpha = request(LeaseRef::Ip(Ipv4Addr::new(10, 0, 0, 1)));

    let output = promote(&alpha, &path, Mode::Yes, "").expect("unchanged");

    assert_eq!(
        output,
        format!(
            "{}: 02:00:00:00:00:01 is already mapped to 10.0.0.1 as alpha on opt1; nothing to write.\n",
            path.display()
        )
    );
    assert_eq!(contents(&path), VARS);
}

#[test]
fn a_duplicate_address_is_rejected_with_the_file_name() {
    let (_dir, path) = vars_file(VARS);
    let onto_alpha = Request {
        ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
        ..beta()
    };

    let err = promote(&onto_alpha, &path, Mode::Yes, "").expect_err("duplicate");

    assert!(
        matches!(
            &err,
            PromoteError::Vars { source: VarsError::DuplicateIp { other, .. }, .. } if *other == mac(1)
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "{}: opt1 already maps 10.0.0.1 to MAC 02:00:00:00:00:01",
            path.display()
        )
    );
    assert_eq!(contents(&path), VARS);
}

#[test]
fn a_missing_vars_file_is_a_read_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("missing.yml");

    let err = promote(&beta(), &path, Mode::Yes, "").expect_err("missing");

    let PromoteError::File { action, source, .. } = &err else {
        panic!("expected a file error, got {err:?}");
    };
    assert_eq!(*action, "read");
    assert_eq!(source.kind(), io::ErrorKind::NotFound);
}

#[test]
fn a_source_error_passes_through() {
    let (_dir, path) = vars_file(VARS);
    let failing = FakeSource::Failing("connection refused".into());

    let err = run(
        &failing,
        &beta(),
        &path,
        Mode::Yes,
        &mut &b""[..],
        &mut Vec::new(),
    )
    .expect_err("source fails");

    assert_eq!(
        err.to_string(),
        "lease source unavailable: connection refused"
    );
}

/// Answers the prompt after replacing the vars file's contents, as an
/// editor would while the user hesitates.
struct EditsWhileAsked {
    path: PathBuf,
    answer: &'static [u8],
}

impl Read for EditsWhileAsked {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        std::fs::write(&self.path, "edited: true\n")?;
        self.answer.read(buf)
    }
}

#[test]
fn a_file_changed_while_asking_is_not_overwritten() {
    let (dir, path) = vars_file(VARS);
    let mut input = BufReader::new(EditsWhileAsked {
        path: path.clone(),
        answer: b"y\n",
    });

    let err = run(
        &source(),
        &beta(),
        &path,
        Mode::Confirm,
        &mut input,
        &mut Vec::new(),
    )
    .expect_err("changed");

    assert!(matches!(err, PromoteError::Changed { .. }), "{err:?}");
    assert_eq!(contents(&path), "edited: true\n");
    assert_eq!(std::fs::read_dir(dir.path()).expect("dir").count(), 1);
}

#[test]
fn a_write_failure_names_the_file_and_leaves_it_whole() {
    use std::os::unix::fs::PermissionsExt;
    /// Read and search only: no file can be created in the directory.
    const READ_ONLY_DIR: u32 = 0o555;
    /// The owner may create files again.
    const WRITABLE_DIR: u32 = 0o755;
    let (dir, path) = vars_file(VARS);
    let read_only = std::fs::Permissions::from_mode(READ_ONLY_DIR);
    std::fs::set_permissions(dir.path(), read_only).expect("chmod");

    let result = promote(&beta(), &path, Mode::Yes, "");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(WRITABLE_DIR))
        .expect("chmod back, so the temp dir is removed");

    let err = result.expect_err("read-only dir");

    assert!(
        matches!(&err, PromoteError::File { action: "write", path: p, source }
            if *p == path && source.kind() == io::ErrorKind::PermissionDenied),
        "{err:?}"
    );
    assert_eq!(contents(&path), VARS);
}

#[test]
fn selects_a_lease_by_address() {
    let leases = vec![
        lease(1, 1, None, LeaseState::Free),
        lease(2, 2, None, LeaseState::Active),
    ];

    let selected = select(leases, LeaseRef::Ip(Ipv4Addr::new(10, 0, 0, 1))).expect("found");

    assert_eq!(selected, lease(1, 1, None, LeaseState::Free));
}

#[test]
fn selects_the_only_active_lease_of_a_mac() {
    let leases = vec![
        lease(3, 1, None, LeaseState::Free),
        lease(1, 1, None, LeaseState::Active),
    ];

    let selected = select(leases, LeaseRef::Mac(mac(1))).expect("found");

    assert_eq!(selected.ip, Ipv4Addr::new(10, 0, 0, 1));
}

#[test]
fn selects_the_only_lease_of_a_mac_whatever_its_state() {
    let leases = vec![lease(3, 1, None, LeaseState::Expired)];

    let selected = select(leases, LeaseRef::Mac(mac(1))).expect("found");

    assert_eq!(selected.ip, Ipv4Addr::new(10, 0, 0, 3));
}

#[test]
fn refuses_to_pick_among_several_active_or_inactive_leases_of_a_mac() {
    for state in [LeaseState::Active, LeaseState::Free] {
        let leases = vec![
            lease(5, 4, None, state.clone()),
            lease(4, 4, None, state.clone()),
        ];

        let err = select(leases, LeaseRef::Mac(mac(4))).expect_err("ambiguous");

        assert_eq!(
            err.to_string(),
            "02:00:00:00:00:04 has leases for 10.0.0.4, 10.0.0.5; promote one by its address",
            "{state:?}"
        );
    }
}

#[test]
fn reports_a_lease_that_is_not_there() {
    let err = select(Vec::new(), LeaseRef::Mac(mac(9))).expect_err("missing");

    assert!(matches!(err, PromoteError::NotFound(LeaseRef::Mac(m)) if m == mac(9)));
    assert_eq!(
        err.to_string(),
        "no lease for 02:00:00:00:00:09; `pflease list` shows the current leases"
    );
}

#[test]
fn parses_a_lease_reference() {
    assert_eq!(
        "10.0.0.1".parse(),
        Ok(LeaseRef::Ip(Ipv4Addr::new(10, 0, 0, 1)))
    );
    assert_eq!("02:00:00:00:00:0a".parse(), Ok(LeaseRef::Mac(mac(0x0a))));
    let err = "camera".parse::<LeaseRef>().expect_err("not a lease");
    assert_eq!(err, ParseLeaseRefError("camera".to_owned()));
    assert_eq!(
        err.to_string(),
        "\"camera\" is neither an IPv4 address nor a MAC address"
    );
}

#[test]
fn maps_the_lease_with_its_own_values_by_default() {
    let promoted = lease(2, 2, Some("beta"), LeaseState::Active);

    assert_eq!(
        mapping(&promoted, &beta()).expect("valid"),
        (
            "opt1".to_owned(),
            StaticMap {
                hostname: "beta".into(),
                mac: mac(2),
                ip: Ipv4Addr::new(10, 0, 0, 2),
                descr: None,
            }
        )
    );
}

#[test]
fn the_request_overrides_hostname_address_interface_and_description() {
    let promoted = lease(2, 2, Some("beta"), LeaseState::Active);
    let request = Request {
        hostname: Some("gamma".into()),
        ip: Some(Ipv4Addr::new(10, 0, 0, 20)),
        interface: Some("opt8".into()),
        descr: Some("Shelf".into()),
        ..beta()
    };

    assert_eq!(
        mapping(&promoted, &request).expect("valid"),
        (
            "opt8".to_owned(),
            StaticMap {
                hostname: "gamma".into(),
                mac: mac(2),
                ip: Ipv4Addr::new(10, 0, 0, 20),
                descr: Some("Shelf".into()),
            }
        )
    );
}

#[test]
fn a_lease_without_hostname_needs_one_from_the_request() {
    let nameless = lease(2, 2, None, LeaseState::Active);

    let err = mapping(&nameless, &beta()).expect_err("no hostname");

    assert_eq!(
        err.to_string(),
        "the lease for 10.0.0.2 has no hostname; give one with --hostname"
    );
}

#[test]
fn a_lease_without_interface_needs_one_from_the_request() {
    let mut unplaced = lease(2, 2, Some("beta"), LeaseState::Active);
    unplaced.interface = None;

    let err = mapping(&unplaced, &beta()).expect_err("no interface");

    assert!(matches!(err, PromoteError::NoInterface(ip) if ip == Ipv4Addr::new(10, 0, 0, 2)));
}

#[test]
fn rejects_hostnames_pfsense_refuses() {
    let too_long = "a".repeat(64);
    for name in [
        "my phone",
        "host.example",
        "-lead",
        "trail-",
        "",
        too_long.as_str(),
    ] {
        let request = Request {
            hostname: Some(name.to_owned()),
            ..beta()
        };

        let err = mapping(&lease(2, 2, None, LeaseState::Active), &request)
            .expect_err("invalid hostname");

        assert!(
            matches!(&err, PromoteError::InvalidHostname(n) if n == name),
            "{name:?}: {err:?}"
        );
    }
}

#[test]
fn accepts_the_longest_hostname_with_underscores_and_inner_hyphens() {
    let name = format!("a_b-{}", "c".repeat(59));
    let request = Request {
        hostname: Some(name.clone()),
        ..beta()
    };

    let (_, map) = mapping(&lease(2, 2, None, LeaseState::Active), &request).expect("valid");

    assert_eq!(map.hostname, name);
}

#[test]
fn rejects_a_description_with_a_control_character() {
    let request = Request {
        descr: Some("line\nbreak".into()),
        ..beta()
    };

    let err = mapping(&lease(2, 2, Some("beta"), LeaseState::Active), &request)
        .expect_err("invalid descr");

    assert!(matches!(&err, PromoteError::InvalidDescr(d) if d == "line\nbreak"));
}
