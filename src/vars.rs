//! The DHCP static mappings in hollingsworth's Ansible vars for pfSense.
//!
//! Ansible owns pfSense's static mappings: `pfsense.yaml` converges them
//! from the `pfsense_dhcp_static_maps` key of the firewall's host vars, one
//! list per pfSense interface (its `config.xml` name, such as `opt8`) of
//! `{hostname, mac, ip, descr?}` entries, and deletes any mapping on a
//! listed interface that its list does not declare. So `promote` edits that
//! file instead of the firewall, and [`apply`] is the edit: it adds or
//! updates one mapping and keeps every comment, blank line, entry order and
//! entry style (flow or block) it does not touch.
//!
//! Decisions per case:
//!
//! - The entry with the mapping's MAC is updated in place: Ansible keys
//!   mappings by MAC. Only fields whose value changes are rewritten, and an
//!   existing `descr` stays unless a new one is given.
//! - With no entry for the MAC, a block entry is appended to the list.
//! - An interface not in `pfsense_dhcp_static_maps` is refused, never
//!   added: listing it would make Ansible delete every mapping pfSense has
//!   there that the new list does not declare.
//! - An interface listed with a value that is not a list (`lan:` alone)
//!   is refused too, with its own error: fixing it is a hand edit.
//! - Two entries with the mapping's MAC, or another entry with its address
//!   or hostname (pfSense refuses a duplicate of any of the three), are
//!   refused. An entry whose `mac` or `ip` does not parse is refused too,
//!   since it could hide a duplicate.

use std::net::Ipv4Addr;
use std::str::FromStr;

use yaml_edit::{Mapping, MappingBuilder, ScalarValue, Sequence, YamlFile, YamlNode};

use crate::MacAddr;

/// Top-level key of the static mappings, per interface.
pub const STATIC_MAPS_KEY: &str = "pfsense_dhcp_static_maps";
/// Entry key of the hostname.
const HOSTNAME: &str = "hostname";
/// Entry key of the hardware address.
const MAC: &str = "mac";
/// Entry key of the fixed address.
const IP: &str = "ip";
/// Entry key of the optional description.
const DESCR: &str = "descr";
/// Words YAML 1.1 (Ansible's `PyYAML`) reads as a boolean or null when
/// plain, compared ignoring case.
const RESERVED_WORDS: [&str; 9] = ["y", "n", "yes", "no", "true", "false", "on", "off", "null"];

/// One static mapping as the vars file declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticMap {
    /// Hostname, without domain.
    pub hostname: String,
    /// Hardware address of the client.
    pub mac: MacAddr,
    /// Fixed address the client gets.
    pub ip: Ipv4Addr,
    /// Description; `None` keeps an existing one, or writes none.
    pub descr: Option<String>,
}

/// What [`apply`] did to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A new entry was appended.
    Added,
    /// The entry with the mapping's MAC was changed.
    Updated,
    /// The entry with the mapping's MAC already says the same.
    Unchanged,
}

/// Why the vars file could not take the mapping.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VarsError {
    /// The file is not YAML.
    #[error("not valid YAML: {0}")]
    Yaml(String),
    /// The file has no `pfsense_dhcp_static_maps` mapping.
    #[error("no `{STATIC_MAPS_KEY}` mapping")]
    NoStaticMaps,
    /// The interface has no list under `pfsense_dhcp_static_maps`.
    #[error(
        "interface `{interface}` has no list under `{STATIC_MAPS_KEY}` (listed: {}); \
         add it by hand: Ansible then deletes every mapping pfSense has there that \
         the list does not declare",
        known.join(", ")
    )]
    UnknownInterface {
        interface: String,
        known: Vec<String>,
    },
    /// The interface is under `pfsense_dhcp_static_maps`, but its value is
    /// not a list (empty, or a scalar or mapping).
    #[error(
        "interface `{0}` under `{STATIC_MAPS_KEY}` is not a list; make it one by hand \
         (`[]` when it has no mapping yet)"
    )]
    NotAList(String),
    /// An entry of the interface's list is not a mapping with a valid
    /// `mac` and `ip`.
    #[error("{interface} entry {position}: {reason}")]
    InvalidEntry {
        interface: String,
        /// 1-based position in the list.
        position: usize,
        reason: String,
    },
    /// More than one entry already has the mapping's MAC.
    #[error("{interface} already has {count} entries with MAC {mac}; fix the file by hand")]
    DuplicateMac {
        interface: String,
        mac: MacAddr,
        count: usize,
    },
    /// Another entry already has the mapping's address.
    #[error("{interface} already maps {ip} to MAC {other}")]
    DuplicateIp {
        interface: String,
        ip: Ipv4Addr,
        other: MacAddr,
    },
    /// Another entry already has the mapping's hostname.
    #[error("{interface} already maps hostname {hostname} to MAC {other}")]
    DuplicateHostname {
        interface: String,
        hostname: String,
        other: MacAddr,
    },
}

/// One entry of an interface's list, as read.
struct Entry {
    node: Mapping,
    mac: MacAddr,
    ip: Ipv4Addr,
    hostname: Option<String>,
    descr: Option<String>,
}

/// `text`, a vars file, with `map` added to or updated in `interface`'s
/// list, and what changed. The text is returned as is when nothing does.
///
/// # Errors
///
/// Returns a [`VarsError`]; see the module documentation for each case.
pub fn apply(text: &str, interface: &str, map: &StaticMap) -> Result<(String, Change), VarsError> {
    let file = YamlFile::from_str(text).map_err(|err| VarsError::Yaml(err.to_string()))?;
    let maps = file
        .document()
        .and_then(|doc| doc.get_mapping(STATIC_MAPS_KEY))
        .ok_or(VarsError::NoStaticMaps)?;
    let list = maps.get_sequence(interface).ok_or_else(|| {
        if maps.contains_key(interface) {
            VarsError::NotAList(interface.to_owned())
        } else {
            VarsError::UnknownInterface {
                interface: interface.to_owned(),
                known: maps.keys().filter_map(|key| text_of(&key)).collect(),
            }
        }
    })?;
    let entries = read_entries(&list, interface)?;
    let change = if let Some(entry) = find_own(&entries, interface, map)? {
        update(entry, map)
    } else {
        list.push(new_entry(map));
        Change::Added
    };
    let edited = if change == Change::Unchanged {
        text.to_owned()
    } else {
        file.to_string()
    };
    Ok((edited, change))
}

/// The entries of `list`, each with a valid `mac` and `ip`.
fn read_entries(list: &Sequence, interface: &str) -> Result<Vec<Entry>, VarsError> {
    list.values()
        .enumerate()
        .map(|(index, node)| {
            read_entry(&node).map_err(|reason| VarsError::InvalidEntry {
                interface: interface.to_owned(),
                position: index + 1,
                reason,
            })
        })
        .collect()
}

fn read_entry(node: &YamlNode) -> Result<Entry, String> {
    let node = node.as_mapping().ok_or("not a mapping")?.clone();
    let field = |key: &str| node.get(key).as_ref().and_then(text_of);
    let mac = field(MAC).ok_or("no `mac`")?;
    let mac = mac.parse().map_err(|_| format!("invalid `mac` {mac:?}"))?;
    let ip = field(IP).ok_or("no `ip`")?;
    let ip = ip.parse().map_err(|_| format!("invalid `ip` {ip:?}"))?;
    Ok(Entry {
        hostname: field(HOSTNAME),
        descr: field(DESCR),
        node,
        mac,
        ip,
    })
}

/// The text of a scalar node; `None` for any other node.
fn text_of(node: &YamlNode) -> Option<String> {
    node.as_scalar().map(yaml_edit::Scalar::as_string)
}

/// The entry with `map`'s MAC, if any, after checking that no other entry
/// has its MAC, address or hostname.
fn find_own<'a>(
    entries: &'a [Entry],
    interface: &str,
    map: &StaticMap,
) -> Result<Option<&'a Entry>, VarsError> {
    let (own, others): (Vec<&Entry>, Vec<&Entry>) =
        entries.iter().partition(|entry| entry.mac == map.mac);
    if own.len() > 1 {
        return Err(VarsError::DuplicateMac {
            interface: interface.to_owned(),
            mac: map.mac,
            count: own.len(),
        });
    }
    if let Some(other) = others.iter().find(|entry| entry.ip == map.ip) {
        return Err(VarsError::DuplicateIp {
            interface: interface.to_owned(),
            ip: map.ip,
            other: other.mac,
        });
    }
    let same_name = |entry: &&&Entry| {
        entry
            .hostname
            .as_ref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&map.hostname))
    };
    if let Some(other) = others.iter().find(same_name) {
        return Err(VarsError::DuplicateHostname {
            interface: interface.to_owned(),
            hostname: map.hostname.clone(),
            other: other.mac,
        });
    }
    Ok(own.first().copied())
}

/// Rewrites the fields of `entry` that differ from `map`.
fn update(entry: &Entry, map: &StaticMap) -> Change {
    let mut change = Change::Unchanged;
    if entry.hostname.as_deref() != Some(map.hostname.as_str()) {
        entry.node.set(HOSTNAME, scalar(&map.hostname));
        change = Change::Updated;
    }
    if entry.ip != map.ip {
        entry.node.set(IP, ScalarValue::plain(map.ip.to_string()));
        change = Change::Updated;
    }
    if let Some(descr) = map
        .descr
        .as_deref()
        .filter(|d| entry.descr.as_deref() != Some(*d))
    {
        entry.node.set(DESCR, scalar(descr));
        change = Change::Updated;
    }
    change
}

/// A block entry for `map`; the MAC is always quoted, as in the file, since
/// YAML 1.1 reads an all-digit one as a base-60 number.
fn new_entry(map: &StaticMap) -> yaml_edit::Document {
    let builder = MappingBuilder::new()
        .pair(HOSTNAME, scalar(&map.hostname))
        .pair(MAC, ScalarValue::double_quoted(map.mac.to_string()))
        .pair(IP, ScalarValue::plain(map.ip.to_string()));
    match &map.descr {
        Some(descr) => builder.pair(DESCR, scalar(descr)),
        None => builder,
    }
    .build_document()
}

/// `text` as a plain scalar when YAML 1.1 reads it back as the same
/// string, else double-quoted.
fn scalar(text: &str) -> ScalarValue {
    if is_plain_safe(text) {
        ScalarValue::plain(text)
    } else {
        ScalarValue::double_quoted(text)
    }
}

/// Whether `text` starts with a letter, holds only letters, digits and
/// ` -_./`, does not end with a space, and is no reserved word.
fn is_plain_safe(text: &str) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || " -_./".contains(c);
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text.chars().all(allowed)
        && !text.ends_with(' ')
        && !RESERVED_WORDS
            .iter()
            .any(|word| word.eq_ignore_ascii_case(text))
}

#[cfg(test)]
#[path = "vars_test.rs"]
mod tests;
