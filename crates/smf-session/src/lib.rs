#![forbid(unsafe_code)]
//! In-process authenticated N1 session lifecycle. Trusted lab RAN provisioning
//! is explicitly simulated; no real N2/PFCP or external packet forwarding.
use icell_amf_nas::Controller;
use icell_nas_session::{pco, Accept, Ambr, Body, SessionMessage, Snssai};
use icell_nas_transport::{Direction, Transport};
use icell_session::{Authorization, Manager, RanPeer, Resources, SessionKey, Slice};
use std::net::Ipv4Addr;

#[derive(Debug)]
pub enum Error {
    NotRegistered,
    Nas(icell_amf_nas::Error),
    Transport(icell_nas_transport::Error),
    Sm(icell_nas_session::Error),
    Session(icell_session::Error),
    UnexpectedMessage,
}
#[derive(Debug)]
pub struct Pending {
    key: SessionKey,
    pti: u8,
    dnn: String,
    slice: Slice,
    resources: Resources,
    pco_request: Option<pco::Request>,
}
impl Pending {
    pub fn resources(&self) -> Resources {
        self.resources
    }
}
pub fn prepare(
    amf: &mut Controller,
    manager: &mut Manager,
    wire: &[u8],
    authorization: &Authorization,
) -> Result<Pending, Error> {
    let supi = amf.registered_supi().ok_or(Error::NotRegistered)?.clone();
    let plain = amf.open_registered_nas(wire).map_err(Error::Nas)?;
    let t = Transport::decode(&plain).map_err(Error::Transport)?;
    let (sm, options) = SessionMessage::decode_with_epco(t.sm).map_err(Error::Sm)?;
    if t.direction != Direction::Uplink
        || !t.initial_request
        || !matches!(sm.body, Body::EstablishmentRequest { .. })
    {
        return Err(Error::UnexpectedMessage);
    }
    let dnn = t.dnn.ok_or(Error::UnexpectedMessage)?;
    let s = t.slice.ok_or(Error::UnexpectedMessage)?;
    let slice = Slice {
        sst: s.sst,
        sd: s.sd,
    };
    let key = SessionKey::new(supi, t.psi).map_err(Error::Session)?;
    let resources = manager
        .prepare(key.clone(), &dnn, slice, authorization)
        .map_err(Error::Session)?;
    Ok(Pending {
        key,
        pti: sm.transaction_id,
        dnn,
        slice,
        resources,
        pco_request: match options {
            Some(pco::Options::Request(r)) => Some(r),
            None => None,
            _ => return Err(Error::UnexpectedMessage),
        },
    })
}
/// Protected NAS Accept is constructed while UPF resources remain tentative.
pub struct AwaitingRan {
    pending: Pending,
    nas: Vec<u8>,
}
impl AwaitingRan {
    pub fn resources(&self) -> Resources {
        self.pending.resources
    }
    pub fn session_id(&self) -> u8 {
        self.pending.key.psi()
    }
    pub fn nas(&self) -> &[u8] {
        &self.nas
    }
}
/// Transform a pending session to its one-shot N2 setup payload. This never
/// activates UPF data flow. Any encoding/security failure releases resources.
pub fn build_accept(
    amf: &mut Controller,
    manager: &mut Manager,
    pending: Pending,
    ambr: Ambr,
) -> Result<AwaitingRan, Error> {
    build_accept_with_pcscf(amf, manager, pending, ambr, None)
}
/// The P-CSCF address must come from trusted reachable IMS topology configuration.
/// Returned only for an authorized IMS DNN session which actually requested it.
pub fn build_accept_with_pcscf(
    amf: &mut Controller,
    manager: &mut Manager,
    pending: Pending,
    ambr: Ambr,
    pcscf: Option<Ipv4Addr>,
) -> Result<AwaitingRan, Error> {
    let result = (|| {
        if amf.registered_supi() != Some(&pending.key.supi) {
            return Err(Error::NotRegistered);
        }
        let resources = pending.resources;
        let options = pending
            .pco_request
            .map(|r| pco::negotiate(r, &pending.dnn, true, pcscf))
            .transpose()
            .map_err(Error::Sm)?
            .flatten()
            .map(pco::Options::Response);
        let message = SessionMessage {
            session_id: pending.key.psi(),
            transaction_id: pending.pti,
            body: Body::EstablishmentAccept(Accept {
                ipv4: resources.ue_ipv4.octets(),
                rule_id: 1,
                qfi: resources.default_qfi,
                downlink: ambr,
                uplink: ambr,
                dnn: Some(pending.dnn.clone()),
                snssai: Some(Snssai {
                    sst: pending.slice.sst,
                    sd: pending.slice.sd,
                }),
            }),
        }
        .encode_with_epco(options)
        .map_err(Error::Sm)?;
        let dl = Transport {
            direction: Direction::Downlink,
            psi: pending.key.psi(),
            initial_request: false,
            dnn: None,
            slice: None,
            sm: &message,
        }
        .encode()
        .map_err(Error::Transport)?;
        amf.protect_registered_nas(&dl).map_err(Error::Nas)
    })();
    match result {
        Ok(nas) => Ok(AwaitingRan { pending, nas }),
        Err(error) => {
            manager.release(&pending.key);
            Err(error)
        }
    }
}
/// Invoke ONLY after caller validates the correlated NGAP resource setup
/// response (AMF/RAN identifiers, PSI, allowed QFI and configured peer).
pub fn activate(
    amf: &Controller,
    manager: &mut Manager,
    awaiting: AwaitingRan,
    ran: RanPeer,
) -> Result<Resources, Error> {
    let result = if amf.registered_supi() != Some(&awaiting.pending.key.supi) {
        Err(Error::NotRegistered)
    } else {
        manager
            .activate(&awaiting.pending.key, ran)
            .map_err(Error::Session)
    };
    if result.is_err() {
        manager.release(&awaiting.pending.key);
    }
    result
}
pub fn abort_awaiting(manager: &mut Manager, awaiting: AwaitingRan) {
    manager.release(&awaiting.pending.key);
}
/// Legacy in-process adapter, for callers that already have a trusted RAN
/// result. New N2 service uses build_accept/activate separately.
pub fn confirm(
    amf: &mut Controller,
    manager: &mut Manager,
    pending: Pending,
    ran: RanPeer,
    ambr: Ambr,
) -> Result<Vec<u8>, Error> {
    // A failed pre-confirmed RAN must not consume a downlink NAS COUNT.
    if ran.teid == 0 || ran.ip.is_unspecified() || ran.ip.is_multicast() || ran.ip.is_broadcast() {
        manager.release(&pending.key);
        return Err(Error::Session(icell_session::Error::InvalidPeer));
    }
    let awaiting = build_accept(amf, manager, pending, ambr)?;
    let nas = awaiting.nas.clone();
    activate(amf, manager, awaiting, ran)?;
    Ok(nas)
}
pub fn abort(manager: &mut Manager, pending: Pending) {
    manager.release(&pending.key);
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_identity::Supi;
    use icell_session::{DnnPolicy, Slice};
    use std::net::Ipv4Addr;
    #[test]
    fn unregistered_build_releases_tentative_resources() {
        let mut manager = Manager::new(Ipv4Addr::new(10, 45, 0, 0), 30, 1).unwrap();
        let supi = Supi::from_imsi("999701234567890").unwrap();
        let key = SessionKey::new(supi.clone(), 1).unwrap();
        let slice = Slice { sst: 1, sd: None };
        let authorization =
            Authorization::from_trusted_policy(supi, DnnPolicy::new("internet", slice, 9).unwrap());
        let resources = manager
            .prepare(key.clone(), "internet", slice, &authorization)
            .unwrap();
        assert!(manager.active_by_teid(resources.upf_teid).is_none());
        let pending = Pending {
            key: key.clone(),
            pti: 1,
            dnn: "internet".into(),
            slice,
            resources,
            pco_request: None,
        };
        let mut amf = Controller::default();
        assert!(matches!(
            build_accept(&mut amf, &mut manager, pending, Ambr { unit: 6, value: 10 }),
            Err(Error::NotRegistered)
        ));
        assert!(manager
            .prepare(key, "internet", slice, &authorization)
            .is_ok());
    }
    #[test]
    fn invalid_confirmation_releases_pending_resources() {
        let mut manager = Manager::new(Ipv4Addr::new(10, 45, 0, 0), 30, 1).unwrap();
        let supi = Supi::from_imsi("999701234567890").unwrap();
        let key = SessionKey::new(supi.clone(), 1).unwrap();
        let slice = Slice { sst: 1, sd: None };
        let authorization =
            Authorization::from_trusted_policy(supi, DnnPolicy::new("internet", slice, 9).unwrap());
        let resources = manager
            .prepare(key.clone(), "internet", slice, &authorization)
            .unwrap();
        let pending = Pending {
            key: key.clone(),
            pti: 1,
            dnn: "internet".into(),
            slice,
            resources,
            pco_request: None,
        };
        let awaiting = AwaitingRan {
            pending,
            nas: vec![1],
        };
        let amf = Controller::default();
        assert!(matches!(
            activate(
                &amf,
                &mut manager,
                awaiting,
                RanPeer {
                    ip: Ipv4Addr::LOCALHOST,
                    teid: 1
                }
            ),
            Err(Error::NotRegistered)
        ));
        assert!(manager.active_by_teid(resources.upf_teid).is_none());
        assert!(manager
            .prepare(key, "internet", slice, &authorization)
            .is_ok());
    }
}
