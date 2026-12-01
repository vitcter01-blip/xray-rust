//! Nowa fork: sticky balancers (`routing.balancers[].sticky`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use xray_config::{parse_xray_json, StickyKeyPart};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};

use super::sticky::{StickyFlow, StickyInstant, StickyLookup, StickyTable, STICKY_MAX_PIN_AGE};
use super::{
    with_retry_excluded, BurstHealthPolicy, OutboundHealthFailure, OutboundHealthState,
    OutboundNodeId, OutboundRouter,
};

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
    let start = StickyInstant::now();
    table.pin("site", a, start);
    // Each use renews it.
    let used = start.later(Duration::from_secs(50));
    assert_eq!(table.lookup("site", used), StickyLookup::Pinned(a));
    table.pin("site", a, used);
    assert_eq!(
        table.lookup("site", start.later(Duration::from_secs(100))),
        StickyLookup::Pinned(a)
    );
    assert_eq!(
        table.lookup("site", start.later(Duration::from_secs(111))),
        StickyLookup::Absent
    );
    assert_eq!(table.len(), 0);
}

#[test]
fn a_full_table_drops_the_least_recently_used() {
    let a = some_node();
    let mut table = StickyTable::with_limits(Duration::from_secs(600), 16);
    let start = StickyInstant::now();
    for index in 0..16u64 {
        table.pin(
            &format!("key{index}"),
            a,
            start.later(Duration::from_secs(index)),
        );
    }
    // `key0` is used again, so `key1` is now the least recently used.
    table.pin("key0", a, start.later(Duration::from_secs(20)));
    assert_eq!(
        table.pin("key16", a, start.later(Duration::from_secs(21))),
        1
    );
    assert_eq!(table.len(), 16);
    let now = start.later(Duration::from_secs(22));
    assert_eq!(table.lookup("key1", now), StickyLookup::Absent);
    for kept in ["key0", "key2", "key15", "key16"] {
        assert_eq!(table.lookup(kept, now), StickyLookup::Pinned(a), "{kept}");
    }
    // Expired pins go first, all of them (`key2` to `key10`), before any
    // still in use.
    let later = start.later(Duration::from_secs(610));
    assert_eq!(table.pin("fresh", a, later), 9);
    assert_eq!(table.lookup("key16", later), StickyLookup::Pinned(a));
    assert_eq!(table.len(), 8);
}

/// Nowa6: `leastPing` keeps a key on its member while it lives, though
/// another becomes faster, and moves it when it dies.
#[test]
fn a_least_ping_pin_holds_until_its_member_dies() {
    let router = router(
        r#"{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "leastPing"},
            "fallbackTag": "direct", "sticky": {}}"#,
    );
    succeed(&router, "proxy-a", 10);
    succeed(&router, "proxy-b", 50);
    succeed(&router, "proxy-c", 80);
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
    succeed(&router, "proxy-b", 5);
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
    // A new key takes the fastest.
    assert_eq!(pick(&router, "other.example").as_deref(), Some("proxy-b"));
    fail(&router, "proxy-a");
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-b"));
}

/// Nowa6: a pinned `leastLoad` member that exceeds `maxRTT` loses its keys,
/// as the strategy would not pick it.
#[test]
fn a_least_load_pin_obeys_max_rtt() {
    let router = router(
        r#"{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "leastLoad",
            "settings": {"expected": 3, "maxRTT": "100ms"}}, "fallbackTag": "direct",
            "sticky": {}}"#,
    );
    for tag in ["proxy-a", "proxy-b", "proxy-c"] {
        succeed(&router, tag, 50);
    }
    let first = pick(&router, "site.example").unwrap();
    assert_eq!(
        pick(&router, "site.example").as_deref(),
        Some(first.as_str())
    );
    // Healthy, but slower than `maxRTT` now.
    succeed(&router, &first, 400);
    assert_eq!(
        router.selection().health_state_of(node(&router, &first)),
        OutboundHealthState::Healthy
    );
    let moved = pick(&router, "site.example").unwrap();
    assert_ne!(moved, first);
    assert_ne!(moved, "direct");
}

/// Nowa6: the device changing network drops every pin.
#[test]
fn pins_go_when_the_network_changes() {
    let router = router(STICKY_ROUND_ROBIN);
    assert_eq!(pick(&router, "one.example").as_deref(), Some("proxy-a"));
    assert_eq!(pick(&router, "two.example").as_deref(), Some("proxy-b"));
    assert_eq!(router.selection().sticky_pins("auto"), 2);
    router.selection().start_health_epoch();
    assert_eq!(router.selection().sticky_pins("auto"), 0);
    // Picked anew: round robin goes on from where it was.
    assert_eq!(pick(&router, "one.example").as_deref(), Some("proxy-c"));
    assert_eq!(router.selection().clear_sticky_pins(), 1);
}

/// Nowa6: a pin ends `STICKY_MAX_PIN_AGE` after it was made, however often
/// it is used; moving it to another member starts its age again.
#[test]
fn a_pin_ends_at_its_max_age_though_used() {
    let a = some_node();
    let b = OutboundNodeId {
        graph_identity: 1,
        index: 1,
    };
    let mut table = StickyTable::with_limits(Duration::from_secs(600), 16);
    let start = StickyInstant::now();
    table.pin("site", a, start);
    table.pin("moved", a, start);
    let mut minute = 0;
    while minute < 30 {
        let now = start.later(Duration::from_secs(minute * 60));
        assert_eq!(
            table.lookup("site", now),
            StickyLookup::Pinned(a),
            "{minute}"
        );
        table.pin("site", a, now);
        if minute == 20 {
            table.pin("moved", b, now);
        } else if let StickyLookup::Pinned(node) = table.lookup("moved", now) {
            table.pin("moved", node, now);
        }
        minute += 5;
    }
    let end = start.later(STICKY_MAX_PIN_AGE);
    assert_eq!(table.lookup("site", end), StickyLookup::Absent);
    assert_eq!(table.lookup("moved", end), StickyLookup::Pinned(b));
    // A table with a shorter age, for the age alone.
    let mut short =
        StickyTable::with_limits(Duration::from_secs(600), 16).with_max_age(Duration::from_secs(5));
    short.pin("site", a, start);
    short.pin("site", a, start.later(Duration::from_secs(4)));
    assert_eq!(
        short.lookup("site", start.later(Duration::from_secs(5))),
        StickyLookup::Absent
    );
}

/// Nowa6: `Instant` on Apple platforms stops while the device sleeps; the
/// wall clock counts that time, and a pin idles out across it.
#[test]
fn a_pin_idles_out_across_sleep() {
    let a = some_node();
    let mut table = StickyTable::with_limits(Duration::from_secs(600), 16);
    let start = StickyInstant::now();
    table.pin("site", a, start);
    assert_eq!(
        table.lookup("site", start.after_sleep(Duration::from_secs(300))),
        StickyLookup::Pinned(a)
    );
    assert_eq!(
        table.lookup("site", start.after_sleep(Duration::from_secs(601))),
        StickyLookup::Absent
    );
}

fn burst_router(balancer: &str, distrust_idle: bool) -> OutboundRouter {
    let router = router(balancer);
    router.selection().use_burst_health(BurstHealthPolicy {
        sampling: 4,
        validity: Duration::from_secs(3_600),
    });
    if distrust_idle {
        router
            .selection()
            .distrust_failed_idle(Duration::from_secs(60));
    }
    router
}

const LEAST_PING_TO_DIRECT: &str = r#"{"tag": "auto", "selector": ["proxy-"],
    "strategy": {"type": "leastPing"}, "fallbackTag": "direct"}"#;

/// Nowa6: under `probeScope: "active"` an idle subject whose latest probe
/// failed is not picked, though its window still holds a success; the
/// window alone (`probeScope: "all"`) still trusts it.
#[test]
fn an_idle_member_whose_latest_probe_failed_is_not_trusted() {
    for distrust_idle in [true, false] {
        let router = burst_router(LEAST_PING_TO_DIRECT, distrust_idle);
        succeed(&router, "proxy-a", 10);
        succeed(&router, "proxy-b", 50);
        assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
        // `proxy-c` never answered; `proxy-b`, idle, fails its full probe.
        fail(&router, "proxy-c");
        fail(&router, "proxy-b");
        assert_eq!(
            router.selection().health_state_of(node(&router, "proxy-b")),
            OutboundHealthState::Healthy,
            "the window still holds a success"
        );
        // `proxy-a`, in use, dies: every sample of its window fails.
        for _ in 0..4 {
            fail(&router, "proxy-a");
        }
        let picked = pick(&router, "site.example");
        if distrust_idle {
            assert_eq!(picked.as_deref(), Some("direct"));
            // Its next probe answers: it is trusted again.
            succeed(&router, "proxy-b", 50);
            assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-b"));
        } else {
            assert_eq!(picked.as_deref(), Some("proxy-b"));
        }
    }
}

/// Nowa6: a member in use keeps Xray-core's judgement, one failed probe
/// among successes included.
#[test]
fn a_member_in_use_survives_one_failed_probe() {
    let router = burst_router(LEAST_PING_TO_DIRECT, true);
    succeed(&router, "proxy-a", 10);
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
    fail(&router, "proxy-a");
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
}

/// Nowa6: a subject picked after it was idle is reported for a prompt
/// probe; picks while it stays in use are not.
#[test]
fn a_member_taken_up_again_is_reported_for_a_probe() {
    let router = burst_router(LEAST_PING_TO_DIRECT, true);
    let selection = router.selection();
    let slots = ["proxy-a", "proxy-b"].map(|tag| selection.leaf_index(node(&router, tag)).unwrap());
    for slot in slots {
        selection.activations().watch(slot, true);
    }
    succeed(&router, "proxy-a", 10);
    succeed(&router, "proxy-b", 50);
    assert_eq!(pick(&router, "site.example").as_deref(), Some("proxy-a"));
    assert!(selection.activations().is_pending(slots[0]));
    assert!(!selection.activations().is_pending(slots[1]));
    selection.activations().clear(slots[0]);
    assert_eq!(pick(&router, "other.example").as_deref(), Some("proxy-a"));
    assert!(!selection.activations().is_pending(slots[0]));
}
