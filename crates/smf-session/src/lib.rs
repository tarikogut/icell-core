#![forbid(unsafe_code)]
//! In-process authenticated N1 session lifecycle. Trusted lab RAN provisioning
//! is explicitly simulated; no real N2/PFCP or external packet forwarding.
use icell_amf_nas::Controller;
use icell_nas_session::{Accept, Ambr, Body, SessionMessage, Snssai};
use icell_nas_transport::{Direction, Transport};
use icell_session::{Authorization, Manager, RanPeer, Resources, SessionKey, Slice};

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
    let sm = SessionMessage::decode(t.sm).map_err(Error::Sm)?;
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
    })
}
/// Caller must supply the trusted RAN endpoint only after simulated or actual
/// user-plane setup. Failure always rolls back local allocations.
pub fn confirm(
    amf: &mut Controller,
    manager: &mut Manager,
    pending: Pending,
    ran: RanPeer,
    ambr: Ambr,
) -> Result<Vec<u8>, Error> {
    let result = (|| {
        if amf.registered_supi() != Some(&pending.key.supi) {
            return Err(Error::NotRegistered);
        }
        let resources = manager
            .activate(&pending.key, ran)
            .map_err(Error::Session)?;
        let message = SessionMessage {
            session_id: pending.key.psi(),
            transaction_id: pending.pti,
            body: Body::EstablishmentAccept(Accept {
                ipv4: resources.ue_ipv4.octets(),
                rule_id: 1,
                qfi: resources.default_qfi,
                downlink: ambr,
                uplink: ambr,
                dnn: Some(pending.dnn),
                snssai: Some(Snssai {
                    sst: pending.slice.sst,
                    sd: pending.slice.sd,
                }),
            }),
        }
        .encode()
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
    if result.is_err() {
        manager.release(&pending.key);
    }
    result
}
pub fn abort(manager: &mut Manager, pending: Pending) {
    manager.release(&pending.key);
}
