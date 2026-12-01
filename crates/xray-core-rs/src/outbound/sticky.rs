//! Nowa fork: sticky balancers, configured as Ferrum configures them
//! (`routing.balancers[].sticky`).
//!
//! A balancer with `sticky` remembers, per key (by default the flow's
//! destination), the member it picked. Later flows of the key take that
//! member again while it stays a member the strategy could pick (alive by
//! the observatory, not passed over by a retried open), and its pin was used
//! within `idleTimeout`. A member that stopped qualifying loses the pin and
//! the strategy picks anew. A flow that fails to open through a member drops
//! every pin to it, so a sticky balancer without an observatory does not
//! keep sending flows to a dead server.
//!
//! The table holds at most `maxKeys` pins; when it is full the expired ones
//! go first, then the least recently used sixteenth.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use xray_config::{RouteContext, RoutingStickyConfig, StickyKeyPart};

use super::OutboundNodeId;

/// What the key of a flow is made of, gathered where routing knows it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StickyFlow<'a> {
    pub(crate) inbound_tag: Option<&'a str>,
    pub(crate) source_ip: Option<IpAddr>,
    pub(crate) user: Option<&'a str>,
    pub(crate) domain: Option<&'a str>,
    pub(crate) ip: Option<&'a IpAddr>,
}

impl<'a> StickyFlow<'a> {
    pub(crate) fn new(
        route: &RouteContext<'a>,
        domain: Option<&'a str>,
        ip: Option<&'a IpAddr>,
    ) -> Self {
        Self {
            inbound_tag: route.inbound_tag,
            source_ip: route.source.map(|source| source.ip()),
            user: route.user,
            domain,
            ip,
        }
    }

    /// The key of this flow under `parts`, or `None` when the flow lacks
    /// every part that varies (a destination without domain or address):
    /// such a flow is not pinned.
    pub(crate) fn key(&self, parts: &[StickyKeyPart]) -> Option<String> {
        let mut key = String::new();
        let mut known = false;
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                key.push('\u{1f}');
            }
            match part {
                StickyKeyPart::User => {
                    if let Some(user) = self.user {
                        key.push_str(user);
                        known = true;
                    }
                }
                StickyKeyPart::SourceIp => {
                    if let Some(ip) = self.source_ip {
                        let _ = write!(key, "{ip}");
                        known = true;
                    }
                }
                StickyKeyPart::Destination => {
                    if let Some(domain) = self.domain.filter(|domain| !domain.is_empty()) {
                        for character in domain.trim_end_matches('.').chars() {
                            key.push(character.to_ascii_lowercase());
                        }
                        known = true;
                    } else if let Some(ip) = self.ip {
                        let _ = write!(key, "{ip}");
                        known = true;
                    }
                }
                StickyKeyPart::InboundTag => {
                    if let Some(tag) = self.inbound_tag {
                        key.push_str(tag);
                        known = true;
                    }
                }
                // No local process is known here: every flow shares it.
                StickyKeyPart::Process => known = true,
            }
        }
        known.then_some(key)
    }
}

#[derive(Debug, Clone, Copy)]
struct StickyPin {
    node: OutboundNodeId,
    last_used: Instant,
}

/// The pins of one sticky balancer.
#[derive(Debug)]
pub(crate) struct StickyTable {
    pins: HashMap<Box<str>, StickyPin>,
    idle_timeout: Duration,
    max_keys: usize,
}

/// What happened to the pin of a key at a lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StickyLookup {
    /// No pin, or one that idled out.
    Absent,
    Pinned(OutboundNodeId),
}

impl StickyTable {
    pub(crate) fn new(config: &RoutingStickyConfig) -> Self {
        Self {
            pins: HashMap::new(),
            idle_timeout: config.idle_timeout,
            max_keys: (config.max_keys as usize).max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(idle_timeout: Duration, max_keys: usize) -> Self {
        Self {
            pins: HashMap::new(),
            idle_timeout,
            max_keys: max_keys.max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pins.len()
    }

    /// The member `key` is pinned to, unless the pin idled out (it is then
    /// dropped). Does not count as a use.
    pub(crate) fn lookup(&mut self, key: &str, now: Instant) -> StickyLookup {
        match self.pins.get(key) {
            Some(pin) if now.saturating_duration_since(pin.last_used) < self.idle_timeout => {
                StickyLookup::Pinned(pin.node)
            }
            Some(_) => {
                self.pins.remove(key);
                StickyLookup::Absent
            }
            None => StickyLookup::Absent,
        }
    }

    /// Pins `key` to `node` as used at `now`. Returns how many other pins
    /// were dropped to make room.
    pub(crate) fn pin(&mut self, key: &str, node: OutboundNodeId, now: Instant) -> usize {
        if let Some(pin) = self.pins.get_mut(key) {
            pin.node = node;
            pin.last_used = now;
            return 0;
        }
        let evicted = if self.pins.len() >= self.max_keys {
            self.make_room(now)
        } else {
            0
        };
        self.pins.insert(
            key.into(),
            StickyPin {
                node,
                last_used: now,
            },
        );
        evicted
    }

    pub(crate) fn unpin(&mut self, key: &str) {
        self.pins.remove(key);
    }

    /// Drops every pin to `node`; returns how many.
    pub(crate) fn unpin_node(&mut self, node: OutboundNodeId) -> usize {
        let before = self.pins.len();
        self.pins.retain(|_, pin| pin.node != node);
        before - self.pins.len()
    }

    fn make_room(&mut self, now: Instant) -> usize {
        let before = self.pins.len();
        let idle_timeout = self.idle_timeout;
        self.pins
            .retain(|_, pin| now.saturating_duration_since(pin.last_used) < idle_timeout);
        if self.pins.len() >= self.max_keys {
            // The least recently used sixteenth, at least one pin, so that a
            // full table is not scanned again at every new key.
            let drop = (self.max_keys / 16).max(1).min(self.pins.len());
            let mut used = self
                .pins
                .values()
                .map(|pin| pin.last_used)
                .collect::<Vec<_>>();
            let (_, threshold, _) = used.select_nth_unstable(drop - 1);
            let threshold = *threshold;
            self.pins.retain(|_, pin| pin.last_used > threshold);
        }
        before - self.pins.len()
    }
}
