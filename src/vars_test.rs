use std::net::Ipv4Addr;

use super::{Change, StaticMap, VarsError, apply, is_plain_safe};
use crate::MacAddr;

/// An anonymized copy of the shape of hollingsworth's pfSense host vars.
const FIXTURE: &str = include_str!("../tests/fixtures/pfsense.home.yml");

/// The fixture's last `opt8` entry, which an added entry follows.
const LAST_OPT8: &str = "      ip: 192.0.2.39\n";

fn mac(last: u8) -> MacAddr {
    MacAddr::new([0x02, 0, 0, 0, 0, last])
}

fn map(hostname: &str, last: u8, ip: [u8; 4]) -> StaticMap {
    StaticMap {
        hostname: hostname.to_owned(),
        mac: mac(last),
        ip: Ipv4Addr::from(ip),
        descr: None,
    }
}

/// `FIXTURE` with `from` (which must occur once) replaced by `to`.
fn fixture_with(from: &str, to: &str) -> String {
    assert_eq!(FIXTURE.matches(from).count(), 1, "{from:?} occurs once");
    FIXTURE.replacen(from, to, 1)
}

#[test]
fn adds_a_block_entry_at_the_end_of_the_interface_list() {
    let new = map("camera", 0x50, [192, 0, 2, 50]);

    let (text, change) = apply(FIXTURE, "opt8", &new).expect("added");

    let added = "      ip: 192.0.2.39\n    - hostname: camera\n      mac: \"02:00:00:00:00:50\"\n      ip: 192.0.2.50\n";
    assert_eq!(change, Change::Added);
    assert_eq!(text, fixture_with(LAST_OPT8, added));
}

#[test]
fn adds_the_description_when_given() {
    let new = StaticMap {
        descr: Some("Front door".into()),
        ..map("camera", 0x50, [192, 0, 2, 50])
    };

    let (text, _) = apply(FIXTURE, "opt8", &new).expect("added");

    let added = "      ip: 192.0.2.39\n    - hostname: camera\n      mac: \"02:00:00:00:00:50\"\n      ip: 192.0.2.50\n      descr: Front door\n";
    assert_eq!(text, fixture_with(LAST_OPT8, added));
}

#[test]
fn updates_the_address_of_a_flow_entry_in_place() {
    let moved = map("node1", 0x11, [192, 0, 2, 21]);

    let (text, change) = apply(FIXTURE, "opt8", &moved).expect("updated");

    assert_eq!(change, Change::Updated);
    assert_eq!(
        text,
        fixture_with(
            "{hostname: node1, mac: \"02:00:00:00:00:11\", ip: 192.0.2.11}",
            "{hostname: node1, mac: \"02:00:00:00:00:11\", ip: 192.0.2.21}",
        )
    );
}

#[test]
fn keeps_the_inline_comment_of_an_updated_entry() {
    let renamed = map("node4", 0x13, [192, 0, 2, 13]);

    let (text, _) = apply(FIXTURE, "opt8", &renamed).expect("updated");

    assert_eq!(
        text,
        fixture_with(
            "{hostname: node3, mac: \"02:00:00:00:00:13\", ip: 192.0.2.13}  # formerly node0",
            "{hostname: node4, mac: \"02:00:00:00:00:13\", ip: 192.0.2.13}  # formerly node0",
        )
    );
}

#[test]
fn updates_hostname_and_description_of_a_block_entry() {
    let renamed = StaticMap {
        descr: Some("Mini PC - shelf".into()),
        ..map("node9", 0x12, [192, 0, 2, 12])
    };

    let (text, change) = apply(FIXTURE, "opt8", &renamed).expect("updated");

    assert_eq!(change, Change::Updated);
    let expected = fixture_with("    - hostname: node2\n", "    - hostname: node9\n");
    let expected = expected.replacen("descr: Mini PC - rack", "descr: Mini PC - shelf", 1);
    assert_eq!(text, expected);
}

#[test]
fn keeps_an_existing_description_when_none_is_given() {
    let renamed = map("node9", 0x12, [192, 0, 2, 12]);

    let (text, _) = apply(FIXTURE, "opt8", &renamed).expect("updated");

    assert_eq!(
        text,
        fixture_with("    - hostname: node2\n", "    - hostname: node9\n")
    );
}

#[test]
fn reports_unchanged_and_returns_the_text_as_is_for_an_identical_entry() {
    let same = StaticMap {
        descr: Some("Mini PC - rack".into()),
        ..map("node2", 0x12, [192, 0, 2, 12])
    };

    assert_eq!(
        apply(FIXTURE, "opt8", &same),
        Ok((FIXTURE.to_owned(), Change::Unchanged))
    );
}

#[test]
fn matches_the_entry_mac_ignoring_case() {
    let text = "pfsense_dhcp_static_maps:\n  lan:\n    - {hostname: a, mac: \"02:00:00:00:00:AB\", ip: 192.0.2.1}\n";
    let same = map("a", 0xab, [192, 0, 2, 1]);

    assert_eq!(
        apply(text, "lan", &same),
        Ok((text.to_owned(), Change::Unchanged))
    );
}

#[test]
fn adds_to_an_empty_flow_list() {
    let text = "pfsense_dhcp_static_maps:\n  lan: []\n";
    let new = map("a", 0x01, [192, 0, 2, 1]);

    assert_eq!(
        apply(text, "lan", &new),
        Ok((
            "pfsense_dhcp_static_maps:\n  lan: [{hostname: a, mac: \"02:00:00:00:00:01\", ip: 192.0.2.1}]\n".to_owned(),
            Change::Added,
        ))
    );
}

#[test]
fn rejects_an_address_another_entry_has() {
    let taken = map("camera", 0x50, [192, 0, 2, 12]);

    assert_eq!(
        apply(FIXTURE, "opt8", &taken),
        Err(VarsError::DuplicateIp {
            interface: "opt8".into(),
            ip: Ipv4Addr::new(192, 0, 2, 12),
            other: mac(0x12),
        })
    );
}

#[test]
fn rejects_moving_an_entry_onto_another_entry_address() {
    let moved = map("node1", 0x11, [192, 0, 2, 13]);

    assert_eq!(
        apply(FIXTURE, "opt8", &moved),
        Err(VarsError::DuplicateIp {
            interface: "opt8".into(),
            ip: Ipv4Addr::new(192, 0, 2, 13),
            other: mac(0x13),
        })
    );
}

#[test]
fn rejects_a_hostname_another_entry_has_ignoring_case() {
    let taken = map("SWITCH", 0x50, [192, 0, 2, 50]);

    assert_eq!(
        apply(FIXTURE, "opt8", &taken),
        Err(VarsError::DuplicateHostname {
            interface: "opt8".into(),
            hostname: "SWITCH".into(),
            other: mac(0x39),
        })
    );
}

#[test]
fn rejects_a_mac_two_entries_already_have() {
    let text = "pfsense_dhcp_static_maps:\n  lan:\n    - {hostname: a, mac: \"02:00:00:00:00:01\", ip: 192.0.2.1}\n    - {hostname: b, mac: \"02:00:00:00:00:01\", ip: 192.0.2.2}\n";

    assert_eq!(
        apply(text, "lan", &map("c", 0x01, [192, 0, 2, 3])),
        Err(VarsError::DuplicateMac {
            interface: "lan".into(),
            mac: mac(0x01),
            count: 2,
        })
    );
}

#[test]
fn checks_duplicates_only_on_the_target_interface() {
    let printer = StaticMap {
        mac: MacAddr::new([0x02, 0, 0, 0, 0x01, 0x10]),
        ..map("printer", 0, [198, 51, 100, 10])
    };

    let (_, change) = apply(FIXTURE, "opt8", &printer).expect("added");

    assert_eq!(change, Change::Added);
}

#[test]
fn refuses_an_interface_the_file_does_not_list() {
    assert_eq!(
        apply(FIXTURE, "lan", &map("a", 0x01, [192, 0, 2, 1])),
        Err(VarsError::UnknownInterface {
            interface: "lan".into(),
            known: vec!["opt8".into(), "opt2".into()],
        })
    );
}

#[test]
fn refuses_a_file_without_static_maps() {
    assert_eq!(
        apply(
            "pfsense_snmp:\n  port: 161\n",
            "lan",
            &map("a", 1, [192, 0, 2, 1])
        ),
        Err(VarsError::NoStaticMaps)
    );
}

#[test]
fn refuses_an_interface_whose_value_is_not_a_list() {
    for value in ["", " text", " {a: b}"] {
        let text = format!("pfsense_dhcp_static_maps:\n  lan:{value}\n");

        let err = apply(&text, "lan", &map("a", 1, [192, 0, 2, 1])).expect_err("not a list");

        assert_eq!(err, VarsError::NotAList("lan".into()), "{value:?}");
        assert_eq!(
            err.to_string(),
            "interface `lan` under `pfsense_dhcp_static_maps` is not a list; make it one by \
             hand (`[]` when it has no mapping yet)"
        );
    }
}

#[test]
fn refuses_an_entry_with_an_invalid_mac() {
    let text = "pfsense_dhcp_static_maps:\n  lan:\n    - {hostname: a, mac: \"02:00:00:00:00:01\", ip: 192.0.2.1}\n    - {hostname: b, mac: nope, ip: 192.0.2.2}\n";

    assert_eq!(
        apply(text, "lan", &map("c", 3, [192, 0, 2, 3])),
        Err(VarsError::InvalidEntry {
            interface: "lan".into(),
            position: 2,
            reason: "invalid `mac` \"nope\"".into(),
        })
    );
}

#[test]
fn refuses_an_entry_without_an_address() {
    let text =
        "pfsense_dhcp_static_maps:\n  lan:\n    - {hostname: a, mac: \"02:00:00:00:00:01\"}\n";

    assert_eq!(
        apply(text, "lan", &map("c", 3, [192, 0, 2, 3])),
        Err(VarsError::InvalidEntry {
            interface: "lan".into(),
            position: 1,
            reason: "no `ip`".into(),
        })
    );
}

#[test]
fn refuses_an_entry_with_an_invalid_address() {
    let text = "pfsense_dhcp_static_maps:\n  lan:\n    - {hostname: a, mac: \"02:00:00:00:00:01\", ip: 999.0.0.1}\n";

    assert_eq!(
        apply(text, "lan", &map("c", 3, [192, 0, 2, 3])),
        Err(VarsError::InvalidEntry {
            interface: "lan".into(),
            position: 1,
            reason: "invalid `ip` \"999.0.0.1\"".into(),
        })
    );
}

#[test]
fn refuses_an_entry_without_a_mac() {
    let text = "pfsense_dhcp_static_maps:\n  lan:\n    - {hostname: a, ip: 192.0.2.1}\n";

    assert_eq!(
        apply(text, "lan", &map("c", 3, [192, 0, 2, 3])),
        Err(VarsError::InvalidEntry {
            interface: "lan".into(),
            position: 1,
            reason: "no `mac`".into(),
        })
    );
}

#[test]
fn refuses_an_entry_that_is_not_a_mapping() {
    let text = "pfsense_dhcp_static_maps:\n  lan:\n    - just text\n";

    assert_eq!(
        apply(text, "lan", &map("c", 3, [192, 0, 2, 3])),
        Err(VarsError::InvalidEntry {
            interface: "lan".into(),
            position: 1,
            reason: "not a mapping".into(),
        })
    );
}

#[test]
fn refuses_text_that_is_not_yaml() {
    let result = apply("a: [b\n", "lan", &map("c", 3, [192, 0, 2, 3]));

    assert!(
        matches!(result, Err(VarsError::Yaml(_))),
        "unexpected {result:?}"
    );
}

#[test]
fn quotes_values_yaml_1_1_would_not_read_as_the_same_string() {
    let new = StaticMap {
        hostname: "yes".into(),
        mac: MacAddr::new([0x12, 0x34, 0x56, 0x12, 0x34, 0x56]),
        ip: Ipv4Addr::new(192, 0, 2, 50),
        descr: Some("Rack: \"top\"".into()),
    };

    let (text, _) = apply(FIXTURE, "opt8", &new).expect("added");

    let added = "      ip: 192.0.2.39\n    - hostname: \"yes\"\n      mac: \"12:34:56:12:34:56\"\n      ip: 192.0.2.50\n      descr: \"Rack: \\\"top\\\"\"\n";
    assert_eq!(text, fixture_with(LAST_OPT8, added));
}

#[test]
fn adds_a_description_alone_to_a_flow_entry() {
    let described = StaticMap {
        descr: Some("Front door".into()),
        ..map("node1", 0x11, [192, 0, 2, 11])
    };

    let (text, change) = apply(FIXTURE, "opt8", &described).expect("updated");

    assert_eq!(change, Change::Updated);
    assert_eq!(
        text,
        fixture_with(
            "{hostname: node1, mac: \"02:00:00:00:00:11\", ip: 192.0.2.11}",
            "{hostname: node1, mac: \"02:00:00:00:00:11\", ip: 192.0.2.11, descr: Front door}",
        )
    );
}

#[test]
fn quotes_a_renamed_hostname_yaml_1_1_would_misread() {
    let renamed = map("1234", 0x11, [192, 0, 2, 11]);

    let (text, change) = apply(FIXTURE, "opt8", &renamed).expect("updated");

    assert_eq!(change, Change::Updated);
    assert_eq!(
        text,
        fixture_with(
            "{hostname: node1, mac: \"02:00:00:00:00:11\", ip: 192.0.2.11}",
            "{hostname: \"1234\", mac: \"02:00:00:00:00:11\", ip: 192.0.2.11}",
        )
    );
}

#[test]
fn plain_safe_text_excludes_every_yaml_1_1_reserved_word_in_any_case() {
    for word in ["y", "N", "Yes", "NO", "true", "False", "ON", "off", "Null"] {
        assert!(!is_plain_safe(word), "{word}");
    }
}

#[test]
fn plain_safe_text_starts_with_a_letter_and_avoids_yaml_syntax() {
    assert!(is_plain_safe("node-1"));
    assert!(is_plain_safe("Mini PC - rack/2.0"));
    assert!(!is_plain_safe("1234"));
    assert!(!is_plain_safe("a: b"));
    assert!(!is_plain_safe("a # b"));
    assert!(!is_plain_safe("trailing "));
    assert!(!is_plain_safe(""));
}
