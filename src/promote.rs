//! `promote`: turn a lease into a static mapping in the Ansible vars file.
//!
//! pfSense's static mappings are owned by Ansible (see [`crate::vars`]), so
//! a mapping written to the firewall would be undone on its next run.
//! `promote` edits the vars file instead and never touches the firewall:
//! it prints the diff, writes it once confirmed, and leaves committing it
//! and running Ansible to the user.

use std::fmt;
use std::io::{self, BufRead, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use similar::TextDiff;

use crate::staged::Staged;
use crate::vars::{self, Change, StaticMap, VarsError};
use crate::{Lease, LeaseSource, LeaseState, MacAddr, SourceError};

/// What to do after the user runs `promote`, printed once the file is
/// written.
pub const NEXT_STEPS: &str = "Next: commit it, open a pull request, and run \
    `just pfsense-dhcp` once it is merged; pflease does not change the firewall.";
/// Longest hostname pfSense accepts: one DNS label.
const MAX_HOSTNAME_LEN: usize = 63;
/// Answers to the confirmation prompt that write the file, ignoring case.
const YES: [&str; 2] = ["y", "yes"];

/// The lease to promote: its address, or its MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseRef {
    Ip(Ipv4Addr),
    Mac(MacAddr),
}

/// Why a string names no lease: it is neither an IPv4 address nor a MAC
/// address; holds the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is neither an IPv4 address nor a MAC address")]
pub struct ParseLeaseRefError(pub String);

impl FromStr for LeaseRef {
    type Err = ParseLeaseRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse()
            .map(Self::Ip)
            .or_else(|_| s.parse().map(Self::Mac))
            .map_err(|_| ParseLeaseRefError(s.to_owned()))
    }
}

impl fmt::Display for LeaseRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Mac(mac) => mac.fmt(f),
        }
    }
}

/// What the command line asks of `promote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The lease to promote.
    pub lease: LeaseRef,
    /// Hostname to map; defaults to the lease's.
    pub hostname: Option<String>,
    /// Fixed address to map; defaults to the lease's.
    pub ip: Option<Ipv4Addr>,
    /// pfSense interface (`config.xml` name) whose list takes the mapping;
    /// defaults to the lease's interface.
    pub interface: Option<String>,
    /// Description to write.
    pub descr: Option<String>,
}

/// Whether `promote` writes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Print the diff only.
    DryRun,
    /// Print the diff, then write when the user confirms.
    Confirm,
    /// Print the diff and write.
    Yes,
}

/// Why `promote` could not run.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PromoteError {
    /// The leases could not be read.
    #[error(transparent)]
    Source(#[from] SourceError),
    /// No current lease matches.
    #[error("no lease for {0}; `pflease list` shows the current leases")]
    NotFound(LeaseRef),
    /// Several leases match, none or more than one of them active.
    #[error("{lease} has leases for {}; promote one by its address", join(ips))]
    Ambiguous { lease: LeaseRef, ips: Vec<Ipv4Addr> },
    /// Neither the lease nor `--hostname` gives a hostname.
    #[error("the lease for {0} has no hostname; give one with --hostname")]
    NoHostname(Ipv4Addr),
    /// The hostname is not one pfSense accepts.
    #[error(
        "invalid hostname {0:?}: use 1-{MAX_HOSTNAME_LEN} letters, digits, `-` or `_`, \
         not starting or ending with `-` (--hostname sets another)"
    )]
    InvalidHostname(String),
    /// The description holds a control character.
    #[error("invalid description {0:?}: control characters are not allowed")]
    InvalidDescr(String),
    /// Neither the lease nor `--interface` names an interface.
    #[error(
        "no interface for {0}: add its subnet to [interfaces] under the pfSense \
         interface name, or give it with --interface"
    )]
    NoInterface(Ipv4Addr),
    /// The vars file cannot take the mapping.
    #[error("{}: {source}", path.display())]
    Vars { path: PathBuf, source: VarsError },
    /// The vars file could not be read or written.
    #[error("cannot {action} {}: {source}", path.display())]
    File {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The vars file changed while the user was asked to confirm.
    #[error("{} changed while waiting for confirmation; nothing written", path.display())]
    Changed { path: PathBuf },
    /// The terminal could not be written to or read from.
    #[error("terminal: {0}")]
    Terminal(#[from] io::Error),
}

fn join(ips: &[Ipv4Addr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Promotes the lease `request` names, from `source`, into the vars file
/// at `path`: prints the diff to `out`, then, per `mode`, writes the file,
/// asking on `out` and reading the answer from `input` for
/// [`Mode::Confirm`].
///
/// # Errors
///
/// Returns a [`PromoteError`] when the lease or the file cannot be read,
/// the request is invalid, or the file refuses the mapping.
pub fn run(
    source: &dyn LeaseSource,
    request: &Request,
    path: &Path,
    mode: Mode,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), PromoteError> {
    let lease = select(source.leases()?, request.lease)?;
    let (interface, map) = mapping(&lease, request)?;
    let text = read(path)?;
    let (edited, change) =
        vars::apply(&text, &interface, &map).map_err(|source| PromoteError::Vars {
            path: path.to_owned(),
            source,
        })?;
    if change == Change::Unchanged {
        writeln!(
            out,
            "{}: {} is already mapped to {} as {} on {interface}; nothing to write.",
            path.display(),
            map.mac,
            map.ip,
            map.hostname,
        )?;
        return Ok(());
    }
    let name = path.display().to_string();
    let diff = TextDiff::from_lines(&text, &edited);
    write!(out, "{}", diff.unified_diff().header(&name, &name))?;
    if !confirmed(mode, path, input, out)? {
        writeln!(out, "{name} not written.")?;
        return Ok(());
    }
    write(path, &text, &edited)?;
    writeln!(out, "Wrote {name}. {NEXT_STEPS}")?;
    Ok(())
}

/// The one lease `lease` names: by address, or by MAC, preferring the
/// only active one when the MAC has several.
///
/// # Errors
///
/// Returns [`PromoteError::NotFound`] or [`PromoteError::Ambiguous`].
pub fn select(leases: Vec<Lease>, lease: LeaseRef) -> Result<Lease, PromoteError> {
    let mut matching: Vec<Lease> = leases
        .into_iter()
        .filter(|candidate| match lease {
            LeaseRef::Ip(ip) => candidate.ip == ip,
            LeaseRef::Mac(mac) => candidate.mac == mac,
        })
        .collect();
    let active: Vec<usize> = (0..matching.len())
        .filter(|&index| matching[index].state == LeaseState::Active)
        .collect();
    match (matching.len(), active.as_slice()) {
        (0, _) => Err(PromoteError::NotFound(lease)),
        (1, _) => Ok(matching.remove(0)),
        (_, &[index]) => Ok(matching.swap_remove(index)),
        _ => {
            let mut ips: Vec<Ipv4Addr> = matching.iter().map(|l| l.ip).collect();
            ips.sort_unstable();
            Err(PromoteError::Ambiguous { lease, ips })
        }
    }
}

/// The interface and the mapping for `lease`, with `request`'s overrides.
///
/// # Errors
///
/// Returns [`PromoteError::NoHostname`], [`PromoteError::InvalidHostname`],
/// [`PromoteError::InvalidDescr`] or [`PromoteError::NoInterface`].
pub fn mapping(lease: &Lease, request: &Request) -> Result<(String, StaticMap), PromoteError> {
    let hostname = request
        .hostname
        .clone()
        .or_else(|| lease.hostname.clone())
        .ok_or(PromoteError::NoHostname(lease.ip))?;
    if !is_hostname(&hostname) {
        return Err(PromoteError::InvalidHostname(hostname));
    }
    if let Some(descr) = request
        .descr
        .as_ref()
        .filter(|d| d.contains(char::is_control))
    {
        return Err(PromoteError::InvalidDescr(descr.clone()));
    }
    let interface = request
        .interface
        .clone()
        .or_else(|| lease.interface.clone())
        .ok_or(PromoteError::NoInterface(lease.ip))?;
    let map = StaticMap {
        hostname,
        mac: lease.mac,
        ip: request.ip.unwrap_or(lease.ip),
        descr: request.descr.clone(),
    };
    Ok((interface, map))
}

/// Whether pfSense takes `name` as a static mapping's hostname: one label
/// of letters, digits, `-` and `_`, not starting or ending with `-`.
fn is_hostname(name: &str) -> bool {
    (1..=MAX_HOSTNAME_LEN).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn read(path: &Path) -> Result<String, PromoteError> {
    std::fs::read_to_string(path).map_err(|source| PromoteError::File {
        action: "read",
        path: path.to_owned(),
        source,
    })
}

/// Replaces `path` with `edited` atomically, unless it no longer holds
/// `text`: checked once `edited` is on disk, just before the rename, so the
/// window for an edit to be lost is as short as it can be without a lock
/// that editors and git would not take anyway.
fn write(path: &Path, text: &str, edited: &str) -> Result<(), PromoteError> {
    let failed = |source| PromoteError::File {
        action: "write",
        path: path.to_owned(),
        source,
    };
    let staged = Staged::new(path, edited).map_err(failed)?;
    if read(path)? != text {
        return Err(PromoteError::Changed {
            path: path.to_owned(),
        });
    }
    staged.commit().map_err(failed)
}

/// Whether to write: never on a dry run, always with [`Mode::Yes`], else
/// when the user answers yes on `input`.
fn confirmed(
    mode: Mode,
    path: &Path,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<bool, PromoteError> {
    match mode {
        Mode::DryRun => Ok(false),
        Mode::Yes => Ok(true),
        Mode::Confirm => {
            write!(out, "Write {}? [y/N] ", path.display())?;
            out.flush()?;
            let mut answer = String::new();
            input.read_line(&mut answer)?;
            let answer = answer.trim();
            Ok(YES.iter().any(|yes| yes.eq_ignore_ascii_case(answer)))
        }
    }
}

#[cfg(test)]
#[path = "promote_test.rs"]
mod tests;
