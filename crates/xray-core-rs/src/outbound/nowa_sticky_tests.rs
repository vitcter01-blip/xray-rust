//! Nowa fork: sticky balancers (`routing.balancers[].sticky`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use xray_config::{parse_xray_json, StickyKeyPart};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};

use super::sticky::{StickyFlow, StickyLookup, StickyTable};
use super::{with_retry_excluded, OutboundHealthFailure, OutboundNodeId, OutboundRouter};

fn router(balancer: &str) -> OutboundRouter {
    let raw = format!(
        r#"{{
            "outbounds": [
                {{"tag": "direct", "protocol": "freedom"}},
                {{"tag": "proxy-a", "protocol": "socks", "settings": {{"address": "192.0.2.1", "port": 1080}}}},
                {{"tag": "proxy-b", "protocol": "socks", "settings": {{"address": "192.0.2.2", "port": 1080}}}},
                {{"tag": "proxy-c", "protocol": "socks", "settings": {{"address": "192.0.2.3", "port": 1080}}}},
                {{"tag": "block", "protocol": "blackhole"}}
            ],
            "routing": {{"balancers": [{balancer}],
                "rules": [{{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}}]}}
        }}"#
    );
    let parsed = parse_xray_json(&raw).expect("synthetic sticky config parses");
    OutboundRouter::new(Arc::new(parsed.config))
}

const ROUND_ROBIN: &str =
    r#"{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "roundRobin"}}"#;
const STICKY_ROUND_ROBIN: &str = r#"{"tag": "auto", "selector": ["proxy-"],
    "strategy": {"type": "roundRobin"}, "fallbackTag": "direct",
    "sticky": {"key": ["destination"], "idleTimeout": "10m", "maxKeys": 64}}"#;

fn pick(router: &OutboundRouter, domain: &str) -> Option<String> {
    match router.select_tcp_outbound_for_session_with_tag(
        &xray_config::RouteContext::default(),
        &Target::new(
            RoutingTargetAddr::Domain(domain.to_owned()),
            443,
            RoutingNetwork::Tcp,
        ),
        true,
    ) {
        Ok(selection) => selection.tag,
        Err(crate::CoreError::BlackholeOutbound) => Some("block".to_owned()),
        Err(error) => panic!("selection failed: {error}"),
    }
}

fn node(router: &OutboundRouter, tag: &str) -> OutboundNodeId {
    router.graph().node_for_tag(tag).unwrap()
}

fn fail(router: &OutboundRouter, tag: &str) {
    router.selection().record_health_probe(
        node(router, tag),
        Err(OutboundHealthFailure::Timeout),
        5_000,
        Instant::now(),
    );
}

fn succeed(router: &OutboundRouter, tag: &str, delay_ms: u64) {
    router.selection().record_health_probe(
        node(router, tag),
        Ok(Duration::from_millis(delay_ms)),
        1_000,
        Instant::now(),
    );
}

#[test]
fn without_sticky_round_robin_moves_on_every_flow() {
    let router = router(ROUND_ROBIN);
    let picks = (0..3)
        .map(|_| pick(&router, "site.example"))
        .collect::<Vec<_>>();
    assert_eq!(
        picks,
        ["proxy-a", "proxy-b", "proxy-c"].map(|tag| Some(tag.to_owned()))
    );
    assert_eq!(router.selection().sticky_pins("auto"), 0);
}

#[test]
fn a_destination_keeps_its_member() {
    let router = router(STICKY_ROUND_ROBIN);
    let first = pick(&router, "site.example");
    for _ in 0..5 {
        assert_eq!(pick(&router, "site.example"), first);
        // Other destinations take the strategy's turn, and keep theirs too.
        let _ = pick(&router, "other.example");
    }
    assert_ne!(pick(&router, "other.example"), first);
    // The case of the name is not part of the key.
    assert_eq!(pick(&router, "SITE.example"), first);
    assert_eq!(router.selection().sticky_pins("auto"), 2);
}

#[test]
fn a_pin_moves_when_its_member_dies_and_stays_moved() {
    let router = router(STICKY_ROUND_ROBIN);
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
    fail(&router, "proxy-a");
    let moved = pick(&router, "site.example");
    assert!(
        matches!(moved.as_deref(), Some("proxy-b" | "proxy-c")),
        "{moved:?}"
    );
    // `proxy-a` comes back; the key stays where it moved.
    succeed(&router, "proxy-a", 10);
    for _ in 0..3 {
        assert_eq!(pick(&router, "site.example"), moved);
    }
}

#[test]
fn a_least_load_pin_needs_a_healthy_member() {
    let router = router(
        r#"{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "leastLoad",
            "settings": {"expected": 3}}, "fallbackTag": "block", "sticky": {}}"#,
    );
    for tag in ["proxy-a", "proxy-b", "proxy-c"] {
        succeed(&router, tag, 50);
    }
    let first = pick(&router, "site.example").unwrap();
    // `expected: 3` spreads flows over three members; the pin holds them.
    for _ in 0..20 {
        assert_eq!(
            pick(&router, "site.example").as_deref(),
            Some(first.as_str())
        );
    }
    fail(&router, &first);
    let moved = pick(&router, "site.example").unwrap();
    assert_ne!(moved, first);
}

#[test]
fn an_open_failure_drops_the_pins_to_its_member() {
    // No observatory: health never changes, only the failed open moves pins.
    let router = router(
        r#"{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "roundRobin"},
            "sticky": {"key": "destination"}}"#,
    );
    assert_eq!(pick(&router, "one.example").as_deref(), Some("proxy-a"));
    assert_eq!(pick(&router, "two.example").as_deref(), Some("proxy-b"));
    assert_eq!(router.selection().sticky_pins("auto"), 2);
    router
        .selection()
        .report_dial_failure(node(&router, "proxy-a"));
    assert_eq!(router.selection().sticky_pins("auto"), 1);
    // `one.example` is picked anew; `two.example` keeps `proxy-b`.
    assert_eq!(pick(&router, "one.example").as_deref(), Some("proxy-c"));
    assert_eq!(pick(&router, "two.example").as_deref(), Some("proxy-b"));
}

#[tokio::test]
async fn a_retried_open_passes_over_the_pin_and_takes_the_new_member() {
    let router = router(STICKY_ROUND_ROBIN);
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
    let proxy_a = node(&router, "proxy-a");
    let retried = with_retry_excluded(vec![proxy_a], async { pick(&router, "site.example") }).await;
    assert!(
        matches!(retried.as_deref(), Some("proxy-b" | "proxy-c")),
        "{retried:?}"
    );
    // The retry that opened rewrote the pin.
    assert_eq!(pick(&router, "site.example"), retried);
}

#[test]
fn the_last_resort_of_a_dead_tier_is_not_pinned() {
    let router = router(
        r#"{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "leastLoad"},
            "fallbackTag": "block", "sticky": {}}"#,
    );
    for tag in ["proxy-a", "proxy-b", "proxy-c"] {
        fail(&router, tag);
    }
    assert!(pick(&router, "site.example").is_some_and(|tag| tag != "block"));
    assert_eq!(router.selection().sticky_pins("auto"), 0);
}

#[test]
fn keys_follow_their_parts() {
    let ip = "192.0.2.9".parse().unwrap();
    let route = xray_config::RouteContext {
        inbound_tag: Some("tun-in"),
        source: Some("10.0.0.2:5000".parse().unwrap()),
        ..xray_config::RouteContext::default()
    };
    let named = StickyFlow::new(&route, Some("Video.Example."), Some(&ip));
    let bare = StickyFlow::new(&route, None, Some(&ip));
    let nothing = StickyFlow::new(&xray_config::RouteContext::default(), None, None);
    let destination = [StickyKeyPart::Destination];
    assert_eq!(named.key(&destination).as_deref(), Some("video.example"));
    assert_eq!(bare.key(&destination).as_deref(), Some("192.0.2.9"));
    assert_eq!(nothing.key(&destination), None);
    assert_eq!(
        named
            .key(&[StickyKeyPart::SourceIp, StickyKeyPart::InboundTag])
            .as_deref(),
        Some("10.0.0.2\u{1f}tun-in")
    );
    assert_eq!(nothing.key(&[StickyKeyPart::Process]).as_deref(), Some(""));
}

fn some_node() -> OutboundNodeId {
    OutboundNodeId {
        graph_identity: 1,
        index: 0,
    }
}

#[test]
fn a_pin_idles_out() {
    let a = some_node();
    let mut table = StickyTable::with_limits(Duration::from_secs(60), 16);
    let start = Instant::now();
    table.pin("site", a, start);
    // Each use renews it.
    let used = start + Duration::from_secs(50);
    assert_eq!(table.lookup("site", used), StickyLookup::Pinned(a));
    table.pin("site", a, used);
    assert_eq!(
        table.lookup("site", start + Duration::from_secs(100)),
        StickyLookup::Pinned(a)
    );
    assert_eq!(
        table.lookup("site", start + Duration::from_secs(111)),
        StickyLookup::Absent
    );
    assert_eq!(table.len(), 0);
}

#[test]
fn a_full_table_drops_the_least_recently_used() {
    let a = some_node();
    let mut table = StickyTable::with_limits(Duration::from_secs(600), 16);
    let start = Instant::now();
    for index in 0..16u64 {
        table.pin(
            &format!("key{index}"),
            a,
            start + Duration::from_secs(index),
        );
    }
    // `key0` is used again, so `key1` is now the least recently used.
    table.pin("key0", a, start + Duration::from_secs(20));
    assert_eq!(table.pin("key16", a, start + Duration::from_secs(21)), 1);
    assert_eq!(table.len(), 16);
    let now = start + Duration::from_secs(22);
    assert_eq!(table.lookup("key1", now), StickyLookup::Absent);
    for kept in ["key0", "key2", "key15", "key16"] {
        assert_eq!(table.lookup(kept, now), StickyLookup::Pinned(a), "{kept}");
    }
    // Expired pins go first, all of them (`key2` to `key10`), before any
    // still in use.
    let later = start + Duration::from_secs(610);
    assert_eq!(table.pin("fresh", a, later), 9);
    assert_eq!(table.lookup("key16", later), StickyLookup::Pinned(a));
    assert_eq!(table.len(), 8);
}
