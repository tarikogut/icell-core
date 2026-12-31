//! Process-lifetime local byte quota/rate meter; intentionally not PFCP QER/URR.
use serde::Deserialize;
use std::{net::Ipv4Addr, time::Instant};

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub ue: Ipv4Addr,
    /// Shared UL+DL inner IP octets over this daemon lifetime.
    pub quota_bytes: u64,
    /// Shared UL+DL inner IP octets per second.
    pub bytes_per_second: u64,
    pub burst_bytes: u64,
}
impl Limits {
    pub(crate) fn valid(self) -> bool {
        self.quota_bytes > 0
            && (1..=1_000_000_000).contains(&self.bytes_per_second)
            && (1..=1_000_000_000).contains(&self.burst_bytes)
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub uplink_packets: u64,
    pub downlink_packets: u64,
    pub quota_denied: u64,
    pub rate_denied: u64,
}
pub(crate) enum Traffic {
    Uplink,
    Downlink,
}
pub(crate) struct Meter {
    limits: Option<Limits>,
    usage: Usage,
    /// Octets times 1e9, retaining fractional refill.
    credits: u128,
    last: Instant,
}
const SCALE: u128 = 1_000_000_000;
impl Meter {
    pub(crate) fn new(limits: Option<Limits>) -> Self {
        Self {
            limits,
            usage: Usage::default(),
            credits: limits.map_or(0, |l| u128::from(l.burst_bytes) * SCALE),
            last: Instant::now(),
        }
    }
    pub(crate) fn usage(&self) -> Usage {
        self.usage
    }
    pub(crate) fn admit(&mut self, len: usize, now: Instant) -> bool {
        let Some(limits) = self.limits else {
            return true;
        };
        let used = self
            .usage
            .uplink_bytes
            .saturating_add(self.usage.downlink_bytes);
        if (len as u64) > limits.quota_bytes.saturating_sub(used) {
            self.usage.quota_denied = self.usage.quota_denied.saturating_add(1);
            return false;
        }
        let elapsed = now.saturating_duration_since(self.last).as_nanos();
        self.last = now;
        self.credits = self
            .credits
            .saturating_add(elapsed.saturating_mul(u128::from(limits.bytes_per_second)))
            .min(u128::from(limits.burst_bytes) * SCALE);
        let cost = (len as u128) * SCALE;
        if cost > self.credits {
            self.usage.rate_denied = self.usage.rate_denied.saturating_add(1);
            return false;
        }
        self.credits -= cost;
        true
    }
    pub(crate) fn sent(&mut self, direction: Traffic, len: usize) {
        let (bytes, packets) = match direction {
            Traffic::Uplink => (&mut self.usage.uplink_bytes, &mut self.usage.uplink_packets),
            Traffic::Downlink => (
                &mut self.usage.downlink_bytes,
                &mut self.usage.downlink_packets,
            ),
        };
        *bytes = bytes.saturating_add(len as u64);
        *packets = packets.saturating_add(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn fractional_refill_and_shared_nonresetting_byte_quota() {
        let mut m = Meter::new(Some(Limits {
            ue: Ipv4Addr::new(10, 45, 0, 2),
            quota_bytes: 60,
            bytes_per_second: 20,
            burst_bytes: 30,
        }));
        let now = m.last;
        assert!(m.admit(30, now));
        m.sent(Traffic::Uplink, 30);
        assert!(!m.admit(11, now + Duration::from_millis(500)));
        assert!(m.admit(10, now + Duration::from_millis(500)));
        m.sent(Traffic::Downlink, 10);
        assert!(m.admit(20, now + Duration::from_millis(1500)));
        m.sent(Traffic::Downlink, 20);
        assert!(!m.admit(1, now + Duration::from_secs(30)));
        assert_eq!(
            m.usage(),
            Usage {
                uplink_bytes: 30,
                downlink_bytes: 30,
                uplink_packets: 1,
                downlink_packets: 2,
                quota_denied: 1,
                rate_denied: 1
            }
        );
    }
}
