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
//!
//! Nowa6: a pin also ends [`STICKY_MAX_PIN_AGE`] after it was made, however
//! often it is used: a member that accepts opens but stalls data would
//! otherwise keep its keys for as long as they are used, since only a failed
//! open drops a pin. Every pin goes when the device changes network
//! ([`StickyTable::clear`]). Ages are measured on two clocks and the longer
//! reading counts: `Instant` on Apple platforms stops while the device
//! sleeps, the wall clock does not (and one set back reads as no time).
//!
//! Memory: a pin is a `hashbrown` bucket of 64 bytes (a 16-byte boxed key,
//! a 16-byte node id, two 16-byte times) and a control byte, at a load of
//! 7/16 to 7/8: 75 to 150 bytes, plus the key's own heap block (32 or 48
//! bytes for a domain of up to 32 characters). About 110 to 200 bytes a pin:
//! some 0.7 MB for a full table of the default 4096 pins, 2.7 MB for the
//! 16384 allowed at most, per sticky balancer. `sticky_pin_stays_small`
//! checks the 64.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Nowa6: the longest a pin lasts from when it was made, uses or not.
pub(crate) const STICKY_MAX_PIN_AGE: Duration = Duration::from_secs(30 * 60);

/// A moment as read from both the monotonic and the wall clock, in
/// milliseconds: 16 bytes, so that a pin stays small.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StickyInstant {
    /// [`crate::runtime_log::monotonic_millis`]: `Instant`, which on Apple
    /// platforms stops while the device sleeps.
    mono_ms: u64,
    /// Since the Unix epoch.
    wall_ms: u64,
}

impl StickyInstant {
    pub(crate) fn now() -> Self {
        Self {
            mono_ms: crate::runtime_log::monotonic_millis(),
            wall_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| {
                    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
                }),
        }
    }

    /// The time since `earlier`: the longer of the two clocks' readings.
    /// The monotonic clock misses the time the device slept; a wall clock
    /// set back reads as zero and leaves the monotonic reading.
    fn since(self, earlier: Self) -> Duration {
        let mono = self.mono_ms.saturating_sub(earlier.mono_ms);
        let wall = self.wall_ms.saturating_sub(earlier.wall_ms);
        Duration::from_millis(mono.max(wall))
    }

    #[cfg(test)]
    pub(crate) fn later(self, elapsed: Duration) -> Self {
        let elapsed = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        Self {
            mono_ms: self.mono_ms + elapsed,
            wall_ms: self.wall_ms + elapsed,
        }
    }

    /// `slept` later by the wall clock only, as after the device slept.
    #[cfg(test)]
    pub(crate) fn after_sleep(self, slept: Duration) -> Self {
        Self {
            mono_ms: self.mono_ms,
            wall_ms: self.wall_ms + u64::try_from(slept.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StickyPin {
    node: OutboundNodeId,
    last_used: StickyInstant,
    /// When the key was pinned to `node`; uses do not move it.
    pinned_at: StickyInstant,
}

/// The pins of one sticky balancer.
#[derive(Debug)]
pub(crate) struct StickyTable {
    pins: HashMap<Box<str>, StickyPin>,
    idle_timeout: Duration,
    max_age: Duration,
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
            max_age: STICKY_MAX_PIN_AGE,
            max_keys: (config.max_keys as usize).max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(idle_timeout: Duration, max_keys: usize) -> Self {
        Self {
            pins: HashMap::new(),
            idle_timeout,
            max_age: STICKY_MAX_PIN_AGE,
            max_keys: max_keys.max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pins.len()
    }

    /// The member `key` is pinned to, unless the pin idled out or grew too
    /// old (it is then dropped). Does not count as a use.
    pub(crate) fn lookup(&mut self, key: &str, now: StickyInstant) -> StickyLookup {
        match self.pins.get(key) {
            Some(pin) if self.is_live(pin, now) => StickyLookup::Pinned(pin.node),
            Some(_) => {
                self.pins.remove(key);
                StickyLookup::Absent
            }
            None => StickyLookup::Absent,
        }
    }

    fn is_live(&self, pin: &StickyPin, now: StickyInstant) -> bool {
        now.since(pin.last_used) < self.idle_timeout && now.since(pin.pinned_at) < self.max_age
    }

    /// Pins `key` to `node` as used at `now`. A key already pinned to `node`
    /// keeps the age of its pin. Returns how many other pins were dropped to
    /// make room.
    pub(crate) fn pin(&mut self, key: &str, node: OutboundNodeId, now: StickyInstant) -> usize {
        if let Some(pin) = self.pins.get_mut(key) {
            if pin.node != node {
                pin.node = node;
                pin.pinned_at = now;
            }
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
                pinned_at: now,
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

    /// Drops every pin, as when the device changed network; returns how
    /// many. The table's memory is given back too.
    pub(crate) fn clear(&mut self) -> usize {
        let dropped = self.pins.len();
        self.pins = HashMap::new();
        dropped
    }

    #[cfg(test)]
    pub(crate) fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    fn make_room(&mut self, now: StickyInstant) -> usize {
        let before = self.pins.len();
        let (idle_timeout, max_age) = (self.idle_timeout, self.max_age);
        self.pins.retain(|_, pin| {
            now.since(pin.last_used) < idle_timeout && now.since(pin.pinned_at) < max_age
        });
        if self.pins.len() >= self.max_keys {
            // The least recently used sixteenth, at least one pin, so that a
            // full table is not scanned again at every new key.
            let drop = (self.max_keys / 16).max(1).min(self.pins.len());
            let mut used = self
                .pins
                .values()
                .map(|pin| pin.last_used.mono_ms)
                .collect::<Vec<_>>();
            let (_, threshold, _) = used.select_nth_unstable(drop - 1);
            let threshold = *threshold;
            self.pins.retain(|_, pin| pin.last_used.mono_ms > threshold);
        }
        before - self.pins.len()
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn sticky_pin_stays_small() {
    assert_eq!(std::mem::size_of::<(Box<str>, StickyPin)>(), 64);
}
