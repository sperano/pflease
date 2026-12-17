//! Command-line interface definition.

use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::PathBuf;

use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{Args, Parser, Subcommand};
use pflease::config::{Layer, Options};
use pflease::promote::{LeaseRef, Mode, Request};
use pflease::{Filter, IpRange, LeaseState, MacPrefix, Sort, SortKey};

/// List and filter the DHCP leases of a pfSense firewall.
#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(flatten)]
    pub config: ConfigArgs,
    #[command(subcommand)]
    pub command: Command,
}

/// Where to find the firewall and the Ansible vars file; each flag overrides
/// the config file and the matching `PFLEASE_*` environment variable.
#[derive(Debug, Default, Args)]
pub struct ConfigArgs {
    /// Config file [default: ~/.config/pflease/config.toml, or under
    /// `XDG_CONFIG_HOME` when it is set to an absolute path].
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Named firewall from the config file's [firewalls.<name>] tables.
    #[arg(long, global = true, value_name = "NAME")]
    pub firewall: Option<String>,
    /// SSH destination of the firewall (hostname, address or ssh alias).
    #[arg(long, global = true)]
    pub host: Option<String>,
    /// SSH user.
    #[arg(long, global = true)]
    pub user: Option<String>,
    /// SSH port.
    #[arg(long, global = true)]
    pub port: Option<NonZeroU16>,
    /// Private key file passed to `ssh -i`.
    #[arg(long, global = true, value_name = "PATH")]
    pub identity_file: Option<PathBuf>,
    /// Path of the lease database on the firewall.
    #[arg(long, global = true, value_name = "PATH")]
    pub lease_file: Option<String>,
    /// Ansible host vars file whose `pfsense_dhcp_static_maps` promote
    /// edits.
    #[arg(long, global = true, value_name = "PATH")]
    pub vars_file: Option<PathBuf>,
}

impl ConfigArgs {
    /// The flags as configuration [`Options`].
    pub fn options(&self) -> Options {
        Options {
            config: self.config.clone(),
            firewall: self.firewall.clone(),
            flags: Layer {
                host: self.host.clone(),
                user: self.user.clone(),
                port: self.port,
                identity_file: self.identity_file.clone(),
                lease_file: self.lease_file.clone(),
                vars_file: self.vars_file.clone(),
                interfaces: None,
            },
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the current DHCP leases, ordered by IP address unless --sort
    /// says otherwise.
    ///
    /// Filters combine with AND; repeating a filter accepts any of its
    /// values.
    List {
        /// Show start and end times in UTC instead of local time.
        #[arg(long)]
        utc: bool,
        /// Also show the static mappings from the firewall's configuration,
        /// in state `static`: the DHCP server hands their addresses out
        /// without recording a lease.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        filter: FilterArgs,
        #[command(flatten)]
        sort: SortArgs,
    },
    /// Make a lease's address a static mapping in the Ansible vars file
    /// (--vars-file), which owns pfSense's static mappings.
    ///
    /// Adds the mapping to its interface's list, or updates the entry with
    /// the lease's MAC, keeping the file's comments and order. Prints the
    /// diff and asks before writing. Never changes the firewall: commit the
    /// file and run `just pfsense-dhcp` once it is merged.
    Promote(PromoteArgs),
}

/// The `promote` arguments.
#[derive(Debug, Args)]
pub struct PromoteArgs {
    /// The lease: its IPv4 address, or its MAC address (the active lease
    /// when the MAC has several).
    #[arg(value_name = "LEASE")]
    pub lease: LeaseRef,
    /// Hostname of the mapping [default: the lease's].
    #[arg(long)]
    pub hostname: Option<String>,
    /// Fixed address of the mapping [default: the lease's]; pfSense refuses
    /// one inside the DHCP pool.
    #[arg(long, value_name = "ADDRESS")]
    pub ip: Option<Ipv4Addr>,
    /// pfSense interface (its config.xml name, such as opt8) whose list
    /// takes the mapping [default: the lease's interface from
    /// [interfaces]].
    #[arg(long, value_name = "NAME")]
    pub interface: Option<String>,
    /// Description of the mapping [default: none, or the entry's own].
    #[arg(long, value_name = "TEXT")]
    pub descr: Option<String>,
    /// Print the diff without writing.
    #[arg(long, conflicts_with = "yes")]
    pub dry_run: bool,
    /// Write without asking.
    #[arg(long, short)]
    pub yes: bool,
}

impl PromoteArgs {
    /// The request these arguments make.
    pub fn request(&self) -> Request {
        Request {
            lease: self.lease,
            hostname: self.hostname.clone(),
            ip: self.ip,
            interface: self.interface.clone(),
            descr: self.descr.clone(),
        }
    }

    /// Whether and how to write.
    pub fn mode(&self) -> Mode {
        match (self.dry_run, self.yes) {
            (true, _) => Mode::DryRun,
            (false, true) => Mode::Yes,
            (false, false) => Mode::Confirm,
        }
    }
}

/// The `list` flags that select leases.
#[derive(Debug, Default, Args)]
pub struct FilterArgs {
    /// Hostname contains PATTERN, ignoring case; leases without a hostname
    /// never match.
    #[arg(long = "hostname", value_name = "PATTERN")]
    pub hostnames: Vec<String>,
    /// MAC address starts with PREFIX (full address or OUI; any of ':', '-',
    /// '.' between digit pairs; any case).
    #[arg(long = "mac", value_name = "PREFIX")]
    pub macs: Vec<MacPrefix>,
    /// Address is RANGE: a CIDR block (10.0.0.0/24), an inclusive range
    /// (10.0.0.10-10.0.0.50) or one address.
    #[arg(long = "ip", value_name = "RANGE")]
    pub ips: Vec<IpRange>,
    /// Lease is in STATE.
    #[arg(
        long = "state",
        value_name = "STATE",
        ignore_case = true,
        value_parser = state_parser(),
    )]
    pub states: Vec<LeaseState>,
    /// Served on interface NAME, matched whole, ignoring case.
    #[arg(long = "interface", value_name = "NAME")]
    pub interfaces: Vec<String>,
}

/// The `list` flags that order leases.
#[derive(Debug, Default, Args)]
pub struct SortArgs {
    /// Sort by column KEY: IPs numerically, hostnames, states and interfaces
    /// ignoring case. Leases missing the value sort last, also with
    /// --reverse; equal values follow in ascending IP order.
    #[arg(
        long = "sort",
        value_name = "KEY",
        default_value = SortKey::Ip.as_str(),
        ignore_case = true,
        value_parser = sort_key_parser(),
    )]
    pub key: SortKey,
    /// Reverse the sort order (missing values still sort last).
    #[arg(long)]
    pub reverse: bool,
}

impl From<&SortArgs> for Sort {
    fn from(args: &SortArgs) -> Self {
        Self {
            key: args.key,
            reverse: args.reverse,
        }
    }
}

/// Accepts only the sort key names, so clap lists them in `--help`.
fn sort_key_parser() -> impl TypedValueParser<Value = SortKey> {
    PossibleValuesParser::new(SortKey::names()).try_map(|name| name.parse::<SortKey>())
}

/// Accepts only the known state names, so clap lists them in `--help` and
/// rejects anything else before it can become [`LeaseState::Other`].
fn state_parser() -> impl TypedValueParser<Value = LeaseState> {
    PossibleValuesParser::new(LeaseState::known_names()).try_map(|name| name.parse::<LeaseState>())
}

impl From<&FilterArgs> for Filter {
    fn from(args: &FilterArgs) -> Self {
        let filter = args
            .hostnames
            .iter()
            .fold(Self::default(), |f, p| f.hostname(p));
        let filter = args.macs.iter().cloned().fold(filter, Self::mac);
        let filter = args.ips.iter().copied().fold(filter, Self::ip);
        let filter = args.states.iter().cloned().fold(filter, Self::state);
        args.interfaces
            .iter()
            .fold(filter, |f, name| f.interface(name))
    }
}

#[cfg(test)]
#[path = "cli_test.rs"]
mod tests;

#[cfg(test)]
#[path = "cli_promote_test.rs"]
mod promote_tests;
