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

/// Nowa6: a sampling period shorter than a minute bounds the full probe
/// interval too, so that idle subjects keep two valid samples.
#[test]
fn full_probe_interval_never_exceeds_a_short_sampling_period() {
    let short = |extra: &str| {
        let raw = format!(
            r#"{{
              "burstObservatory": {{"subjectSelector": ["proxy-"],
                "pingConfig": {{"interval": "10s", "sampling": 2}},
                "probeScope": "active"{extra}}},
              "outbounds": [{{"tag": "direct", "protocol": "freedom"}}]
            }}"#
        );
        let parsed = parse_xray_json(&raw).unwrap_or_else(|error| panic!("{extra}: {error:?}"));
        let warned = warnings(&parsed);
        (
            parsed
                .config
                .burst_observatory
                .unwrap()
                .scope
                .full_probe_interval,
            warned,
        )
    };
    // The period is 20 s.
    assert_eq!(short(""), (Duration::from_secs(20), Vec::new()));
    for interval in ["30s", "5m", "15s"] {
        assert_eq!(
            short(&format!(r#", "fullProbeInterval": "{interval}""#)),
            (
                Duration::from_secs(20),
                vec!["$.burstObservatory.fullProbeInterval".to_owned()]
            ),
            "{interval}"
        );
    }
    // Below a minute is raised to a minute, but never past the period.
    assert_eq!(
        short(r#", "fullProbeInterval": "5s""#),
        (
            Duration::from_secs(20),
            vec!["$.burstObservatory.fullProbeInterval".to_owned()]
        )
    );
    assert_eq!(
        short(r#", "fullProbeInterval": "20s""#),
        (Duration::from_secs(20), Vec::new())
    );
}

/// Nowa6: `idleTimeout` is at least a second and at most seven days,
/// written as a number or as a string.
#[test]
fn sticky_idle_timeout_is_bounded() {
    let week = Duration::from_secs(7 * 24 * 3600);
    for (raw, expected, warns) in [
        (r#"{"idleTimeout": "500ms"}"#, Duration::from_secs(1), true),
        (r#"{"idleTimeout": 0.2}"#, Duration::from_secs(1), true),
        (r#"{"idleTimeout": "1s"}"#, Duration::from_secs(1), false),
        (r#"{"idleTimeout": "720h"}"#, week, false),
        (r#"{"idleTimeout": 1000000000}"#, week, false),
    ] {
        let (parsed, warned) = sticky(&format!(r#", "sticky": {raw}"#));
        assert_eq!(parsed.unwrap().idle_timeout, expected, "{raw}");
        assert_eq!(
            warned == ["$.routing.balancers[0].sticky.idleTimeout"],
            warns,
            "{raw}: {warned:?}"
        );
    }
}

/// Nowa6: a whole number written as a float is a count; a fraction is not.
#[test]
fn sticky_max_keys_takes_whole_floats() {
    let (parsed, warned) = sticky(r#", "sticky": {"maxKeys": 4096.0}"#);
    assert_eq!(parsed.unwrap().max_keys, 4_096);
    assert!(warned.is_empty());
    for raw in [
        r#"{"maxKeys": 1.5}"#,
        r#"{"maxKeys": -16.0}"#,
        r#"{"maxKeys": "4096"}"#,
    ] {
        let error =
            parse_xray_json(&with_balancer(&format!(r#", "sticky": {raw}"#))).expect_err(raw);
        assert!(
            format!("{error:?}").contains("non-negative whole number"),
            "{raw}: {error:?}"
        );
    }
}
