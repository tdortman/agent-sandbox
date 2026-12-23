//! Compact policy JSON formatting and round-trip parsing.

use std::{num::NonZeroU16, path::PathBuf};

use agent_sandbox_core::{
    DbusMessageKind, DbusRule, DbusTarget, DeviceAccess, FileAccess, FilesystemRule, HttpRule,
    NetworkRule, Policy, ResourceAccess, ResourceKind, ResourceRule, SecretAccess, SecretPartition,
    SecretRule, SecretTarget, SudoRule,
    merge_policy::{parse_policy, policy_json},
    remote::{KeyUse, Operation, RemoteHost},
};

#[test]
fn policy_json_keeps_flat_rules_single_line_and_round_trips() {
    let mut policy = Policy::default();
    policy.network.direct.allow = vec![NetworkRule::new("api.example.com", 443, "global")];
    policy.network.http.allow = vec![HttpRule {
        url: "https://api.example.com/v1?a=1,2".into(),
        methods: vec!["GET".into(), "POST".into()],
        port: NonZeroU16::new(443).expect("443 is nonzero"),
        comment: Some("quoted \"label\"".into()),
    }];
    policy.sudo.allow = vec![SudoRule {
        argv: vec!["systemctl".into(), "status".into()],
        comment: Some("ops".into()),
    }];
    policy.filesystem.allow = vec![FilesystemRule::new("/var/data", FileAccess::Read, "data")];
    policy.resources.allow = vec![ResourceRule::new(
        ResourceKind::Device,
        "/dev/null",
        ResourceAccess::Device(DeviceAccess::ReadWrite),
        "",
    )];
    policy.dbus.allow = vec![DbusRule::new(
        DbusTarget::session(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
            DbusMessageKind::MethodCall,
            "",
            Vec::new(),
        ),
        "global",
    )];
    policy.secrets.allow = vec![SecretRule {
        target: SecretTarget {
            partition: SecretPartition::Host,
            collection: "login".into(),
            attributes: std::iter::once(("service".into(), "github".into())).collect(),
            label: None,
            access: SecretAccess::Read,
        },
        comment: Some("gh".into()),
    }];
    policy.ssh_keys.allow = vec![KeyUse {
        fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        namespace: Some("git".into()),
    }];
    let mut host = RemoteHost {
        workspace: Some(PathBuf::from("~/work")),
        deny: vec![Operation::Sftp],
        group_deny: vec![PathBuf::from("/etc/deny.list")],
        ..RemoteHost::default()
    };
    host.filesystem
        .allow
        .push(FilesystemRule::new("./src", FileAccess::Read, ""));
    host.network.direct.allow.push(NetworkRule {
        host: "db.internal".into(),
        port: 5432,
        comment: None,
    });
    policy.remote_hosts.insert("worker".into(), host);

    let json = policy_json(&policy).expect("serialize policy");
    let parsed = parse_policy(&json).expect("round-trip parse");
    assert_eq!(*parsed, policy);

    assert!(json.contains(
        "        { \"host\": \"api.example.com\", \"port\": 443, \"comment\": \"global\" }"
    ));
    assert!(json.contains(
        "        { \"methods\": [\"GET\", \"POST\"], \"url\": \"https://api.example.com/v1?a=1,2\", \"port\": 443, \"comment\": \"quoted \\\"label\\\"\" }"
    ));
    assert!(json.contains("      { \"argv\": [\"systemctl\", \"status\"], \"comment\": \"ops\" }"));
    assert!(json.contains(
        "      { \"path\": \"/var/data\", \"access\": \"read\", \"comment\": \"data\" }"
    ));
    assert!(json.contains(
        "      { \"kind\": \"device\", \"path\": \"/dev/null\", \"access\": \"open_read_write\", \
         \"comment\": \"\" }"
    ));
    assert!(json.contains(
        "      { \"fingerprint\": \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\", \
         \"namespace\": \"git\" }"
    ));
    assert!(
        json.contains("          { \"path\": \"./src\", \"access\": \"read\", \"comment\": \"\" }")
    );
    assert!(json.contains("            { \"host\": \"db.internal\", \"port\": 5432 }"));
    assert!(json.contains("      {\n        \"target\": {\n          \"bus\": \"session\""));
    assert!(json.contains("      {\n        \"partition\": \"host\""));
}

#[test]
fn policy_json_omits_empty_optional_sections() {
    let json = policy_json(&Policy::default()).expect("serialize empty policy");
    assert_eq!(
        *parse_policy(&json).expect("parse empty"),
        Policy::default()
    );
    for section in [
        "\"dbus\"",
        "\"secrets\"",
        "\"remote_hosts\"",
        "\"ssh_keys\"",
    ] {
        assert!(
            !json.contains(section),
            "unexpected section {section} in {json}"
        );
    }
}
