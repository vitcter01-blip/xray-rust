//! Nowa fork: the keys Ferrum added and the fork reads, `sticky` of a
//! balancer and `probeScope`, `fullProbeInterval`, `fullProbeOnDialError` of
//! the burst observatory. Without them the parsed config is what it was.

use std::time::Duration;

use xray_config::{
    parse_xray_json, BurstProbeScope, DiagnosticSeverity, RoutingStickyConfig, StickyKeyPart,
};

fn with_balancer(sticky: &str) -> String {
    format!(
        r#"{{
          "outbounds": [
            {{"tag": "direct", "protocol": "freedom"}},
            {{"tag": "proxy-a", "protocol": "socks", "settings": {{"address": "192.0.2.1", "port": 1080}}}}
          ],
          "routing": {{"balancers": [{{"tag": "auto", "selector": ["proxy-"],
            "strategy": {{"type": "leastLoad"}}, "fallbackTag": "direct"{sticky}}}]}}
        }}"#
    )
}

fn warnings(parsed: &xray_config::ParsedConfig) -> Vec<String> {
    parsed
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Warning)
        .filter_map(|diagnostic| diagnostic.path.clone())
        .collect()
}

fn sticky(raw: &str) -> (Option<RoutingStickyConfig>, Vec<String>) {
    let parsed =
        parse_xray_json(&with_balancer(raw)).unwrap_or_else(|error| panic!("{raw}: {error:?}"));
    let warned = warnings(&parsed);
    (parsed.config.routing.balancers[0].sticky.clone(), warned)
}

#[test]
fn a_balancer_without_sticky_is_unchanged() {
    assert_eq!(sticky(""), (None, Vec::new()));
    assert_eq!(sticky(r#", "sticky": null"#), (None, Vec::new()));
}

#[test]
fn sticky_reads_ferrum_keys_with_defaults() {
    assert_eq!(
        sticky(r#", "sticky": {}"#).0,
        Some(RoutingStickyConfig {
            key: vec![StickyKeyPart::Destination],
            idle_timeout: Duration::from_secs(600),
            max_keys: 4_096,
        })
    );
    assert_eq!(
        sticky(r#", "sticky": {"key": ["sourceIP", "destination", "sourceIP"], "idleTimeout": "30m", "maxKeys": 1000}"#).0,
        Some(RoutingStickyConfig {
            key: vec![StickyKeyPart::SourceIp, StickyKeyPart::Destination],
            idle_timeout: Duration::from_secs(1_800),
            max_keys: 1_000,
        })
    );
    let (parsed, _) = sticky(r#", "sticky": {"key": "inboundTag", "idleTimeout": 90}"#);
    let parsed = parsed.unwrap();
    assert_eq!(parsed.key, [StickyKeyPart::InboundTag]);
    assert_eq!(parsed.idle_timeout, Duration::from_secs(90));
}

#[test]
fn sticky_max_keys_is_bounded_with_a_warning() {
    for (raw, max_keys) in [
        (r#"{"maxKeys": 3}"#, 16),
        (r#"{"maxKeys": 1000000}"#, 16_384),
    ] {
        let (parsed, warned) = sticky(&format!(r#", "sticky": {raw}"#));
        assert_eq!(parsed.unwrap().max_keys, max_keys, "{raw}");
        assert_eq!(warned, ["$.routing.balancers[0].sticky.maxKeys"], "{raw}");
    }
}

#[test]
fn sticky_rejects_what_it_cannot_read() {
    for raw in [
        r#"{"key": ["country"]}"#,
        r#"{"idleTimeout": -5}"#,
        r#"{"idleTimeout": "soon"}"#,
        r#"{"maxKeys": -1}"#,
        r#"{"ttl": 600}"#,
        r#"true"#,
    ] {
        assert!(
            parse_xray_json(&with_balancer(&format!(r#", "sticky": {raw}"#))).is_err(),
            "{raw}"
        );
    }
}

fn with_burst(extra: &str) -> String {
    format!(
        r#"{{
          "burstObservatory": {{"subjectSelector": ["proxy-"],
            "pingConfig": {{"interval": "1m", "sampling": 4}}{extra}}},
          "outbounds": [{{"tag": "direct", "protocol": "freedom"}}]
        }}"#
    )
}

fn scope(extra: &str) -> (BurstProbeScope, Vec<String>) {
    let parsed =
        parse_xray_json(&with_burst(extra)).unwrap_or_else(|error| panic!("{extra}: {error:?}"));
    let warned = warnings(&parsed);
    (parsed.config.burst_observatory.unwrap().scope, warned)
}

#[test]
fn a_burst_observatory_without_probe_scope_pings_everything() {
    let (parsed, warned) = scope("");
    assert!(!parsed.active_only);
    assert!(warned.is_empty());
    let (parsed, _) = scope(r#", "probeScope": "all""#);
    assert!(!parsed.active_only);
}

#[test]
fn probe_scope_active_reads_its_intervals() {
    // A sampling period of four minutes bounds the default five.
    assert_eq!(
        scope(r#", "probeScope": "active""#),
        (
            BurstProbeScope {
                active_only: true,
                full_probe_interval: Duration::from_secs(240),
                full_probe_on_dial_error: true,
            },
            Vec::new()
        )
    );
    assert_eq!(
        scope(
            r#", "probeScope": "Active", "fullProbeInterval": "2m", "fullProbeOnDialError": false"#
        ),
        (
            BurstProbeScope {
                active_only: true,
                full_probe_interval: Duration::from_secs(120),
                full_probe_on_dial_error: false,
            },
            Vec::new()
        )
    );
    for (interval, seconds) in [("10s", 60), ("10m", 240)] {
        let (parsed, warned) = scope(&format!(
            r#", "probeScope": "active", "fullProbeInterval": "{interval}""#
        ));
        assert_eq!(
            parsed.full_probe_interval,
            Duration::from_secs(seconds),
            "{interval}"
        );
        assert_eq!(
            warned,
            ["$.burstObservatory.fullProbeInterval"],
            "{interval}"
        );
    }
}

#[test]
fn full_probe_keys_without_active_scope_warn() {
    let (parsed, warned) = scope(r#", "fullProbeInterval": "2m""#);
    assert!(!parsed.active_only);
    assert_eq!(warned, ["$.burstObservatory"]);
}

#[test]
fn probe_scope_rejects_what_it_cannot_read() {
    for extra in [
        r#", "probeScope": "some""#,
        r#", "probeScope": 1"#,
        r#", "probeScope": "active", "fullProbeInterval": "-1m""#,
        r#", "fullProbeOnDialError": "yes""#,
    ] {
        assert!(parse_xray_json(&with_burst(extra)).is_err(), "{extra}");
    }
}
