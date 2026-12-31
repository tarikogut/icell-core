//! Trusted local orchestration between PCF/SMF resources, prepaid quota,
//! actual UPF process-lifetime meter and PFCP usage bridge. Single-shot grant:
//! no renewal/reconfiguration or persistence of the UPF's local meter.
#![forbid(unsafe_code)]
use icell_charging::CreditBackend;
use icell_pcf_client::AuthorizedPolicy;
use icell_session::{Manager, Resources};
use icell_upf::{Daemon, Limits};
use icell_usage_charging::{Binding, Bridge, Report};
#[derive(Debug)]
pub enum Error {
    Invalid,
    Policy,
    Charging(icell_usage_charging::Error),
    Usage,
}
pub struct NativeCredit {
    bridge: Bridge,
    binding: Binding,
    res: Resources,
    limits: Limits,
}
impl NativeCredit {
    /// Establish initial quota before creating UPF meter; default PCF grant must
    /// identify the same synthetic subscriber. Shared rate conservatively uses
    /// smaller of UL/DL AMBR rather than claiming independent directional QER.
    pub async fn reserve<B: CreditBackend>(
        binding: Binding,
        policy: &AuthorizedPolicy,
        manager: &mut Manager,
        backend: &mut B,
        burst: u64,
    ) -> Result<Self, Error> {
        let p = policy.decision();
        let rate = u64::from(p.ambr_ul_bps.min(p.ambr_dl_bps)) / 8;
        if rate == 0
            || !(1..=1500).contains(&burst)
            || binding.subscriber != format!("imsi-{}", policy.key().supi.imsi())
        {
            return Err(Error::Invalid);
        }
        let bridge = Bridge::new(binding.clone()).map_err(Error::Charging)?;
        let res = policy.prepare(manager).map_err(|_| Error::Policy)?;
        let d = match bridge.reserve(backend).await {
            Ok(d) => d,
            Err(e) => {
                manager.release(policy.key());
                return Err(Error::Charging(e));
            }
        };
        if d.granted == 0 {
            manager.release(policy.key());
            return Err(Error::Invalid);
        }
        let limits = Limits {
            ue: res.ue_ipv4,
            quota_bytes: d.granted,
            bytes_per_second: rate,
            burst_bytes: burst,
        };
        Ok(Self {
            bridge,
            binding,
            res,
            limits,
        })
    }
    pub fn limits(&self) -> Limits {
        self.limits
    }
    pub fn resources(&self) -> Resources {
        self.res
    }
    pub fn bridge(&self) -> &Bridge {
        &self.bridge
    }
    /// Snapshot measured from a trusted native UPF after PFCP delete (not supplied
    /// by UE). One final cumulative report for this grant. Additional credit
    /// returned by backend must not be installed into this static meter.
    pub fn report(
        &self,
        daemon: &Daemon,
        sequence: u32,
        start: u32,
        end: u32,
    ) -> Result<Report, Error> {
        // This adapter is explicitly dedicated to one UE and a retired N4 session.
        if daemon.session_count() != 0 || daemon.usage_snapshot().count() != 1 {
            return Err(Error::Usage);
        }
        let u = daemon.usage(self.res.ue_ipv4).ok_or(Error::Usage)?;
        let octets = u
            .uplink_bytes
            .checked_add(u.downlink_bytes)
            .ok_or(Error::Usage)?;
        if octets > self.limits.quota_bytes {
            return Err(Error::Usage);
        }
        let report = Report {
            cp_seid: self.binding.cp_seid,
            sequence,
            urr: self.binding.urr,
            report_sequence: 0,
            start,
            end,
            octets,
            quota_trigger: octets == self.limits.quota_bytes,
        };
        report.encode().map_err(Error::Charging)?;
        Ok(report)
    }
}
