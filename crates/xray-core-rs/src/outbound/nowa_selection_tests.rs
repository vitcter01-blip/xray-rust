//! NowaVPN: a balancer that observed every member dead tries one of them
//! instead of its blackhole fallback, and a retried open passes over the
//! members its flow already failed through.

use std::sync::Arc;
use std::time::Instant;

use xray_config::parse_xray_json;
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};

use super::{with_retry_excluded, OutboundHealthFailure, OutboundNodeId, OutboundRouter};

fn router(balancers: &str, rules: &str) -> OutboundRouter {
    let raw = format!(
        r#"{{
            "outbounds": [
                {{"tag": "direct", "protocol": "freedom"}},
                {{"tag": "proxy-a", "protocol": "socks", "settings": {{"address": "192.0.2.1", "port": 1080}}}},
                {{"tag": "proxy-b", "protocol": "socks", "settings": {{"address": "192.0.2.2", "port": 1080}}}},
                {{"tag": "low-c", "protocol": "socks", "settings": {{"address": "192.0.2.3", "port": 1080}}}},
                {{"tag": "block", "protocol": "blackhole"}},
                {{"tag": "LOOP-LOW", "protocol": "loopback", "settings": {{"inboundTag": "LOW-REROUTE"}}}}
            ],
            "routing": {{"balancers": {balancers}, "rules": {rules}}}
        }}"#
    );
    let parsed = parse_xray_json(&raw).expect("synthetic balancer config parses");
    OutboundRouter::new(Arc::new(parsed.config))
}

const TO_BALANCER: &str = r#"[{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}]"#;

fn least_load(fallback: &str) -> String {
    format!(
        r#"[{{"tag": "auto", "selector": ["proxy-"], "strategy": {{"type": "leastLoad"}},
            "fallbackTag": "{fallback}"}}]"#
    )
}

fn target() -> Target {
    Target::new(
        RoutingTargetAddr::Domain("example.test".to_owned()),
        443,
        RoutingNetwork::Tcp,
    )
}

/// The tag the flow is routed to; a blackhole, which no TCP transport
/// compiles from, as `block`.
fn selected(router: &OutboundRouter) -> Option<String> {
    match router.select_tcp_outbound_for_session_with_tag(
        &xray_config::RouteContext::default(),
        &target(),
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

fn fail(router: &OutboundRouter, tag: &str, at_unix_ms: u64) {
    router.selection().record_health_probe(
        node(router, tag),
        Err(OutboundHealthFailure::Timeout),
        at_unix_ms,
        Instant::now(),
    );
}

fn succeed(router: &OutboundRouter, tag: &str, delay_ms: u64) {
    router.selection().record_health_probe(
        node(router, tag),
        Ok(std::time::Duration::from_millis(delay_ms)),
        1_000,
        Instant::now(),
    );
}

#[test]
fn every_member_dead_tries_the_one_that_failed_longest_ago_instead_of_block() {
    let router = router(&least_load("block"), TO_BALANCER);
    fail(&router, "proxy-a", 5_000);
    fail(&router, "proxy-b", 3_000);
    assert_eq!(selected(&router).as_deref(), Some("proxy-b"));
    fail(&router, "proxy-b", 7_000);
    assert_eq!(selected(&router).as_deref(), Some("proxy-a"));
}

#[test]
fn a_member_not_yet_observed_is_tried_before_block() {
    let router = router(&least_load("block"), TO_BALANCER);
    // Nothing probed yet: `leastLoad` picks none, as in Xray-core.
    assert_eq!(selected(&router).as_deref(), Some("proxy-a"));
    fail(&router, "proxy-a", 5_000);
    assert_eq!(selected(&router).as_deref(), Some("proxy-b"));
}

#[test]
fn a_fallback_that_is_not_a_blackhole_is_kept() {
    let router = router(&least_load("direct"), TO_BALANCER);
    fail(&router, "proxy-a", 5_000);
    fail(&router, "proxy-b", 3_000);
    assert_eq!(selected(&router).as_deref(), Some("direct"));
}

#[test]
fn a_chain_of_tiers_still_falls_to_the_next_tier_first() {
    let balancers = r#"[
        {"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "leastLoad"}, "fallbackTag": "LOOP-LOW"},
        {"tag": "low", "selector": ["low-"], "strategy": {"type": "leastLoad"}, "fallbackTag": "block"}
    ]"#;
    let rules = r#"[
        {"type": "field", "inboundTag": ["LOW-REROUTE"], "balancerTag": "low"},
        {"type": "field", "network": "tcp,udp", "balancerTag": "auto"}
    ]"#;
    let router = router(balancers, rules);
    fail(&router, "proxy-a", 5_000);
    fail(&router, "proxy-b", 3_000);
    succeed(&router, "low-c", 50);
    assert_eq!(selected(&router).as_deref(), Some("low-c"));
    // The last tier dead too: its own member, not the blackhole.
    fail(&router, "low-c", 6_000);
    assert_eq!(selected(&router).as_deref(), Some("low-c"));
}

#[test]
fn a_rule_that_routes_to_the_blackhole_is_kept() {
    let rules = r#"[{"type": "field", "network": "tcp", "port": "443", "outboundTag": "block"}]"#;
    let router = router(&least_load("block"), rules);
    assert_eq!(selected(&router).as_deref(), Some("block"));
}

#[tokio::test]
async fn a_retry_passes_over_the_members_its_flow_failed_through() {
    let balancers = r#"[{"tag": "auto", "selector": ["proxy-"], "strategy": {"type": "leastPing"},
        "fallbackTag": "block"}]"#;
    let router = router(balancers, TO_BALANCER);
    succeed(&router, "proxy-a", 20);
    succeed(&router, "proxy-b", 80);
    assert_eq!(selected(&router).as_deref(), Some("proxy-a"));
    let proxy_a = node(&router, "proxy-a");
    let proxy_b = node(&router, "proxy-b");
    let retried = with_retry_excluded(vec![proxy_a], async { selected(&router) }).await;
    assert_eq!(retried.as_deref(), Some("proxy-b"));
    // Every member tried: the last resort passes over them too.
    let exhausted =
        with_retry_excluded(vec![proxy_a, proxy_b], async { selected(&router) }).await;
    assert_eq!(exhausted.as_deref(), Some("block"));
    // The exclusion holds only inside its scope.
    assert_eq!(selected(&router).as_deref(), Some("proxy-a"));
}
