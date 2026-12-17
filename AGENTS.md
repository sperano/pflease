# Repository agent guidance

Canonical, tool-neutral guidance for coding agents. Tool-specific files
(`CLAUDE.md`) import this file instead of copying it.

## Overview

`pflease` is a Rust command-line tool that reads the DHCP leases of a pfSense
firewall and shows them in the terminal.

Goals, in order:

1. List every lease (IP, MAC, hostname, start/end, state, interface).
2. Filter and sort them (by hostname, MAC, IP range, state, interface).
3. Promote a lease to a static mapping (through hollingsworth's Ansible
   vars, not the firewall).

Leases are read over SSH from the single configured pfSense firewall. The
verified deployment runs pfSense Plus 26.03 with ISC `dhcpd`, so the source
is the ISC lease database (`/var/dhcpd/var/db/dhcpd.leases`); the last lease
block for each IP takes precedence. The lease file records no interface, so
interface names come from the IPv4 subnets in the `[interfaces]` table of
the settings file below (see `src/subnets.rs`). `/conf/config.xml` is read
only for the static mappings `list --all` shows; keep it in memory and never
log it because it contains secrets.

Shell out to `ssh` so the user's `~/.ssh/config`, agent and `known_hosts`
apply and no crypto crate is needed. Current access uses the
key-authenticated `admin` account; keep the SSH host and user in runtime
configuration rather than in source. The REST API package is not installed on the target firewall and is
in maintenance mode, and ISC DHCP is deprecated; keep transport and parsing
separate behind the `LeaseSource` trait so a Kea reader can replace the
parser and lease-file path without changing the display or filter code.
Static mappings are owned by Ansible in the hollingsworth repository, which
deletes any mapping on a listed interface that its vars do not declare, so
`promote` never writes to the firewall: it edits the
`pfsense_dhcp_static_maps` list of the Ansible host vars file (`vars_file`)
with a lossless YAML editor (see `src/vars.rs`), and the user commits it and
runs Ansible. Recorded, anonymized source fixtures are in `tests/fixtures/`.

Settings come from `~/.config/pflease/config.toml` (or `--config`), then
`PFLEASE_*` environment variables, then flags; see `src/config.rs`. No
setting holds a secret: SSH keys stay with `ssh`.

## Commands

```bash
cargo build
cargo run -- --help
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

CI (`.github/workflows/ci.yml`) runs the last three; green means all three
pass.

## Conventions

- Edition 2024, stable toolchain; `unsafe` is forbidden and clippy's
  `pedantic` group is on (see `[lints]` in `Cargo.toml`).
- Named constants, not magic numbers.
- Files stay under about 500 lines and functions under about 50; compose
  small functions.
- Unit tests live in a sibling file, never inline: `src/foo.rs` declares
  `#[cfg(test)] #[path = "foo_test.rs"] mod tests;` and the tests go in
  `src/foo_test.rs`.
- Tests never reach a real firewall: parse recorded fixtures and use a fake
  lease source.
- Errors carry context up to `main`, which prints them and exits non-zero;
  no `unwrap`/`expect` outside tests.
- Never commit credentials, firewall hostnames or real lease data.
