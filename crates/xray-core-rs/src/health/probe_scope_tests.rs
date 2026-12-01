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
use super::{run_burst_observatory, BurstObservatoryRuntime};
use crate::outbound::OutboundRouter;

/// A fast `proxy-a` and a slow `proxy-b` under `leastPing`, the burst
/// observatory over both pinging every 100 ms on average.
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
            sampling: 4,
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
