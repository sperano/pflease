use std::net::Ipv4Addr;

use clap::Parser;
use clap::error::ErrorKind;
use pflease::MacAddr;
use pflease::promote::{LeaseRef, Mode, Request};

use super::{Cli, Command, PromoteArgs};

fn promote_args(extra: &[&str]) -> Result<PromoteArgs, ErrorKind> {
    let args: Vec<&str> = ["pflease", "promote"]
        .iter()
        .chain(extra)
        .copied()
        .collect();
    match Cli::try_parse_from(args).map_err(|err| err.kind())?.command {
        Command::Promote(args) => Ok(args),
        Command::List { .. } => unreachable!("parsed a promote command"),
    }
}

#[test]
fn takes_the_lease_by_address_or_mac_with_every_override() {
    let args = promote_args(&[
        "02-00-00-00-00-0A",
        "--hostname",
        "camera",
        "--ip",
        "192.0.2.50",
        "--interface",
        "opt8",
        "--descr",
        "Front door",
    ])
    .expect("parses");

    assert_eq!(
        args.request(),
        Request {
            lease: LeaseRef::Mac(MacAddr::new([0x02, 0, 0, 0, 0, 0x0a])),
            hostname: Some("camera".into()),
            ip: Some(Ipv4Addr::new(192, 0, 2, 50)),
            interface: Some("opt8".into()),
            descr: Some("Front door".into()),
        }
    );
    assert_eq!(
        promote_args(&["192.0.2.7"])
            .expect("parses")
            .request()
            .lease,
        LeaseRef::Ip(Ipv4Addr::new(192, 0, 2, 7))
    );
}

#[test]
fn asks_before_writing_unless_dry_run_or_yes() {
    let mode = |extra: &[&str]| promote_args(extra).expect("parses").mode();

    assert_eq!(mode(&["192.0.2.7"]), Mode::Confirm);
    assert_eq!(mode(&["192.0.2.7", "--dry-run"]), Mode::DryRun);
    assert_eq!(mode(&["192.0.2.7", "--yes"]), Mode::Yes);
    assert_eq!(mode(&["192.0.2.7", "-y"]), Mode::Yes);
}

#[test]
fn rejects_dry_run_with_yes() {
    assert_eq!(
        promote_args(&["192.0.2.7", "--dry-run", "--yes"]).err(),
        Some(ErrorKind::ArgumentConflict)
    );
}

#[test]
fn rejects_a_lease_that_is_neither_an_address_nor_a_mac() {
    assert_eq!(
        promote_args(&["camera"]).err(),
        Some(ErrorKind::ValueValidation)
    );
}

#[test]
fn requires_the_lease() {
    assert_eq!(
        promote_args(&[]).err(),
        Some(ErrorKind::MissingRequiredArgument)
    );
}
