//! Nowa fork: `probeScope: "active"` of the burst observatory. The pings of
//! two local SOCKS servers are counted while a `leastPing` balancer keeps
//! picking the faster one.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::watch;
use xray_config::{BurstPingConfig, BurstProbeScope};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};
use xray_transport::TransportDialer;

use super::tests::{parse, socks, socks_server};
use super::{
    burst_schedule, run_burst_observatory, BurstKick, BurstObservatoryRuntime, ConnectivityGate,
    PingRole, PingSource,
};
use crate::outbound::OutboundRouter;

/// A fast `proxy-a` and a slow `proxy-b` under `leastPing`, the burst
/// observatory over both pinging every 100 ms on average.
/// (Nowa6: forty samples, so that the period is four seconds.)
struct Bench {
    core: crate::Core,
    router: Arc<OutboundRouter>,
    connects_a: Arc<AtomicUsize>,
    connects_b: Arc<AtomicUsize>,
    shutdown: watch::Sender<bool>,
    observer: tokio::task::JoinHandle<()>,
    servers: Vec<tokio::task::JoinHandle<()>>,
}

impl Bench {
    async fn start(scope: Option<BurstProbeScope>, dial_error_cooldown: Duration) -> Self {
        let (port_a, connects_a, server_a) = socks_server(Duration::ZERO).await;
        let (port_b, connects_b, server_b) = socks_server(Duration::from_millis(60)).await;
        let config = parse(&json!({
            "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                "port": 0, "settings": {"auth": "noauth"}}],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                socks("proxy-a", "127.0.0.1", port_a),
                socks("proxy-b", "127.0.0.1", port_b),
            ],
            "routing": {
                "balancers": [{"tag": "auto", "selector": ["proxy-"],
                    "strategy": {"type": "leastPing"}, "fallbackTag": "direct"}],
                "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}],
            },
        }));
        let mut core = crate::Core::new(config).expect("build core");
        core.start().await.expect("start core");
        let router = Arc::clone(&core.outbound_router);
        let ping = BurstPingConfig {
            destination: "http://192.0.2.1/generate_204".to_owned(),
            connectivity: None,
            interval: Duration::from_millis(100),
            // A period of four seconds: full probe intervals up to it stand
            // (nowa6 lowers longer ones to the period).
            sampling: 40,
            timeout: Duration::from_secs(2),
            http_method: "GET".to_owned(),
        };
        let selection = router.selection_handle();
        selection.use_burst_health(crate::outbound::BurstHealthPolicy {
            sampling: ping.sampling as usize,
            validity: ping.sample_validity(),
        });
        let nodes = router
            .graph()
            .leaf_nodes_matching_prefixes(&["proxy-".to_owned()]);
        let resolver = crate::system_dns_resolver();
        let mut runtime = BurstObservatoryRuntime::new(
            ping,
            nodes,
            Arc::clone(&router),
            selection,
            Arc::clone(&resolver),
            resolver,
            Arc::new(TransportDialer::system().expect("system dialer")),
        )
        .with_full_probe_dial_error_cooldown(dial_error_cooldown);
        if let Some(scope) = scope {
            runtime = runtime.with_scope(scope);
        }
        let (shutdown, shutdown_rx) = watch::channel(false);
        let observer = tokio::spawn(run_burst_observatory(runtime, shutdown_rx));
        Self {
            core,
            router,
            connects_a,
            connects_b,
            shutdown,
            observer,
            servers: vec![server_a, server_b],
        }
    }

    fn pick(&self) -> Option<String> {
        self.router
            .select_tcp_outbound_for_session_with_tag(
                &xray_config::RouteContext::default(),
                &Target::new(
                    RoutingTargetAddr::Domain("example.test".to_owned()),
                    443,
                    RoutingNetwork::Tcp,
                ),
                true,
            )
            .ok()
            .and_then(|selection| selection.tag)
    }

    /// Picks through the balancer every 20 ms for `period`, as traffic would.
    async fn traffic(&self, period: Duration) {
        let until = tokio::time::Instant::now() + period;
        while tokio::time::Instant::now() < until {
            let _ = self.pick();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.connects_a.load(Ordering::Acquire),
            self.connects_b.load(Ordering::Acquire),
        )
    }

    async fn stop(mut self) {
        self.shutdown.send(true).expect("observer listens");
        (&mut self.observer).await.expect("observer stops");
        self.core.stop().await.expect("stop core");
        for server in self.servers {
            server.abort();
        }
    }
}

fn active(full_probe_interval: Duration, on_dial_error: bool) -> Option<BurstProbeScope> {
    Some(BurstProbeScope {
        active_only: true,
        full_probe_interval,
        full_probe_on_dial_error: on_dial_error,
    })
}

/// Waits until the balancer picks `proxy-a`, both servers observed.
async fn settle(bench: &Bench) {
    tokio::time::timeout(Duration::from_secs(4), async {
        while bench.pick().as_deref() != Some("proxy-a") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the balancer settles on proxy-a");
}

#[tokio::test]
async fn without_probe_scope_every_subject_is_pinged_on_schedule() {
    let bench = Bench::start(None, Duration::from_secs(30)).await;
    settle(&bench).await;
    let (a0, b0) = bench.counts();
    bench.traffic(Duration::from_millis(1_500)).await;
    let (a1, b1) = bench.counts();
    // About fifteen pings each: the one in use and the one that is not.
    assert!(a1 - a0 >= 8, "proxy-a pinged {} times", a1 - a0);
    assert!(b1 - b0 >= 8, "proxy-b pinged {} times", b1 - b0);
    bench.stop().await;
}

#[tokio::test]
async fn active_scope_pings_the_member_in_use_and_the_rest_by_full_probes() {
    let bench = Bench::start(
        active(Duration::from_millis(600), false),
        Duration::from_secs(30),
    )
    .await;
    settle(&bench).await;
    let (a0, b0) = bench.counts();
    bench.traffic(Duration::from_millis(1_500)).await;
    let (a1, b1) = bench.counts();
    // The member in use keeps its schedule.
    assert!(a1 - a0 >= 8, "proxy-a pinged {} times", a1 - a0);
    // The other one only by the full probes, every 600 ms.
    assert!(
        (1..=4).contains(&(b1 - b0)),
        "proxy-b pinged {} times",
        b1 - b0
    );
    bench.stop().await;
}

#[tokio::test]
async fn active_scope_without_traffic_pings_only_by_full_probes() {
    let bench = Bench::start(
        active(Duration::from_secs(60), false),
        Duration::from_secs(30),
    )
    .await;
    // The kick of the first round pings both once.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (a0, b0) = bench.counts();
    assert!(
        a0 >= 1 && b0 >= 1,
        "the kick pings every subject: {a0}, {b0}"
    );
    // No balancer picks anything: nothing is pinged until the full probe.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(bench.counts(), (a0, b0));
    bench.stop().await;
}

#[tokio::test]
async fn active_scope_probes_everything_after_a_dial_error() {
    for on_dial_error in [true, false] {
        let bench = Bench::start(
            active(Duration::from_secs(60), on_dial_error),
            Duration::from_millis(100),
        )
        .await;
        settle(&bench).await;
        bench.traffic(Duration::from_millis(400)).await;
        let (_, b0) = bench.counts();
        // A flow fails to open through `proxy-a`, the member in use.
        let proxy_a = bench.router.graph().node_for_tag("proxy-a").unwrap();
        bench.router.selection().report_dial_failure(proxy_a);
        bench.traffic(Duration::from_millis(400)).await;
        let (_, b1) = bench.counts();
        if on_dial_error {
            assert!(b1 > b0, "proxy-b is pinged after the dial error");
        } else {
            assert_eq!(b1, b0, "proxy-b waits for its full probe");
        }
        bench.stop().await;
    }
}

/// Nowa6: a runtime over three subjects that are never pinged, for the
/// observatory's bookkeeping alone.
fn quiet_runtime(
    interval: Duration,
    sampling: u32,
    scope: Option<BurstProbeScope>,
) -> (Arc<OutboundRouter>, BurstObservatoryRuntime) {
    let config = parse(&json!({
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            socks("proxy-a", "192.0.2.1", 1080),
            socks("proxy-b", "192.0.2.2", 1080),
            socks("proxy-c", "192.0.2.3", 1080),
        ],
        "routing": {
            "balancers": [{"tag": "auto", "selector": ["proxy-"],
                "strategy": {"type": "leastPing"}, "fallbackTag": "direct"}],
            "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}],
        },
    }));
    let router = Arc::new(OutboundRouter::new(Arc::new(config)));
    let ping = BurstPingConfig {
        destination: "http://192.0.2.1/generate_204".to_owned(),
        connectivity: None,
        interval,
        sampling,
        timeout: Duration::from_secs(2),
        http_method: "GET".to_owned(),
    };
    let selection = router.selection_handle();
    selection.use_burst_health(crate::outbound::BurstHealthPolicy {
        sampling: ping.sampling as usize,
        validity: ping.sample_validity(),
    });
    let nodes = router
        .graph()
        .leaf_nodes_matching_prefixes(&["proxy-".to_owned()]);
    let resolver = crate::system_dns_resolver();
    let mut runtime = BurstObservatoryRuntime::new(
        ping,
        nodes,
        Arc::clone(&router),
        selection,
        Arc::clone(&resolver),
        resolver,
        Arc::new(TransportDialer::system().expect("system dialer")),
    );
    if let Some(scope) = scope {
        runtime = runtime.with_scope(scope);
    }
    (router, runtime)
}

fn pick_tag(router: &OutboundRouter) -> Option<String> {
    router
        .select_tcp_outbound_for_session_with_tag(
            &xray_config::RouteContext::default(),
            &Target::new(
                RoutingTargetAddr::Domain("example.test".to_owned()),
                443,
                RoutingNetwork::Tcp,
            ),
            true,
        )
        .ok()
        .and_then(|selection| selection.tag)
}

/// Nowa6: under `probeScope: "active"` every subject gets its kick ping,
/// and only that one while idle, though a sampling ping of the subject
/// falls before it (the kick after a network change waits a second).
#[tokio::test]
async fn kick_pings_are_not_taken_by_sampling_pings() {
    use rand::SeedableRng;
    let (_router, mut runtime) = quiet_runtime(
        Duration::from_millis(100),
        40,
        active(Duration::from_secs(4), true),
    );
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    // Forty pings per subject over four seconds: several fall within the
    // first second, before the kick.
    let schedule = burst_schedule(
        3,
        40,
        Duration::from_secs(4),
        Some(BurstKick::NetworkChange),
        &mut rng,
    );
    for subject in 0..3 {
        let first = schedule
            .iter()
            .find(|ping| ping.subject == subject)
            .unwrap();
        assert!(
            !first.kick,
            "a sampling ping of {subject} comes before its kick"
        );
    }
    let mut wanted = Vec::new();
    for ping in &schedule {
        if runtime.scheduled_ping_wanted(ping.subject, ping.kick) {
            wanted.push((ping.subject, ping.kick));
        }
    }
    wanted.sort_unstable();
    assert_eq!(wanted, [(0, true), (1, true), (2, true)]);
}

/// Nowa6: a subject a balancer takes up after being idle goes first in the
/// queue, unless it was pinged within the reprobe cooldown.
#[tokio::test]
async fn a_member_taken_up_again_is_probed_first() {
    let (router, mut runtime) = quiet_runtime(
        Duration::from_secs(60),
        4,
        active(Duration::from_secs(240), true),
    );
    let selection = router.selection();
    let [a, b, c] =
        ["proxy-a", "proxy-b", "proxy-c"].map(|tag| router.graph().node_for_tag(tag).unwrap());
    let now = std::time::Instant::now();
    for (node, delay) in [(a, 10), (b, 50), (c, 80)] {
        selection.record_health_probe(node, Ok(Duration::from_millis(delay)), 1_000, now);
    }
    // A full probe is under way for `proxy-c`.
    runtime.full_probe.queue.push_back(2);
    assert_eq!(pick_tag(&router).as_deref(), Some("proxy-a"));
    assert_eq!(runtime.take_activations(tokio::time::Instant::now()), 1);
    assert_eq!(runtime.full_probe.queue, [0, 2]);
    // Picked again while in use: no new probe.
    assert_eq!(pick_tag(&router).as_deref(), Some("proxy-a"));
    assert_eq!(runtime.take_activations(tokio::time::Instant::now()), 0);
    // `proxy-a` dies; `proxy-b`, idle, is taken up, but was pinged a moment
    // ago: its sample is fresh.
    runtime.last_ping.insert(b, tokio::time::Instant::now());
    for _ in 0..4 {
        selection.record_health_probe(
            a,
            Err(crate::outbound::OutboundHealthFailure::Timeout),
            2_000,
            std::time::Instant::now(),
        );
    }
    assert_eq!(pick_tag(&router).as_deref(), Some("proxy-b"));
    assert_eq!(runtime.take_activations(tokio::time::Instant::now()), 0);
}

/// Nowa6: a full probe interval longer than a short sampling period is
/// lowered to it at run time too, below a minute if need be.
#[tokio::test]
async fn full_probe_interval_is_clamped_to_a_short_sampling_period() {
    let (_, runtime) = quiet_runtime(
        Duration::from_secs(10),
        2,
        active(Duration::from_secs(60), true),
    );
    assert_eq!(runtime.scope.full_probe_interval, Duration::from_secs(20));
    let (_, runtime) = quiet_runtime(
        Duration::from_secs(60),
        4,
        active(Duration::from_secs(120), true),
    );
    assert_eq!(runtime.scope.full_probe_interval, Duration::from_secs(120));
}

/// Nowa6: dial errors bring a full probe at most once per two intervals,
/// and at most every 30 s.
#[tokio::test]
async fn dial_error_full_probes_are_no_more_frequent_than_scope_all() {
    let (_, runtime) = quiet_runtime(
        Duration::from_secs(60),
        4,
        active(Duration::from_secs(240), true),
    );
    assert_eq!(runtime.dial_error_cooldown(), Duration::from_secs(120));
    let (_, runtime) = quiet_runtime(
        Duration::from_secs(10),
        4,
        active(Duration::from_secs(40), true),
    );
    assert_eq!(runtime.dial_error_cooldown(), Duration::from_secs(30));
}

/// Nowa6: while the network is taken to be down, queued pings wait for the
/// next canary instead of being dropped; pings a round's end cancelled do
/// not count as fresh, and the queued and reported ones are queued again.
#[tokio::test(start_paused = true)]
async fn queued_pings_wait_for_the_gate_and_cancelled_ones_return() {
    let mut gate = ConnectivityGate::default();
    let now = tokio::time::Instant::now();
    assert_eq!(gate.next_admit(now), Some(now));
    gate.network_down(PingRole::Scheduled, now, Duration::from_secs(60));
    let canary_at = gate.next_admit(now).expect("a canary is due later");
    assert!(canary_at > now);
    assert!(gate.admit(now).is_none());
    assert_eq!(gate.admit(canary_at), Some(PingRole::Canary));
    assert_eq!(gate.next_admit(canary_at), None, "the canary is out");

    let (router, mut runtime) = quiet_runtime(
        Duration::from_secs(60),
        4,
        active(Duration::from_secs(240), true),
    );
    let [a, b, c] =
        ["proxy-a", "proxy-b", "proxy-c"].map(|tag| router.graph().node_for_tag(tag).unwrap());
    runtime.in_flight.insert(a, (now, PingSource::Scheduled));
    runtime.in_flight.insert(b, (now, PingSource::Queued));
    runtime.in_flight.insert(c, (now, PingSource::Reported));
    assert_eq!(runtime.pinged_at(b), Some(now));
    runtime.requeue_cancelled();
    assert!(runtime.in_flight.is_empty());
    assert_eq!(runtime.pinged_at(b), None, "a cancelled ping is not fresh");
    let mut queued = runtime.full_probe.queue.iter().copied().collect::<Vec<_>>();
    queued.sort_unstable();
    assert_eq!(queued, [1, 2]);
}
