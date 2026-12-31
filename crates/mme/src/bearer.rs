//! Actual narrow S11 loopback client. Allocates only through a responding SGW.
use crate::{Error, Profile, Result};
use icell_gtpv2c::{s11::EstablishedS11, Fteid, Ie, MessageType, Packet};
use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    time::Duration,
};
pub trait BearerBackend {
    fn create(&mut self, profile: &Profile, apn: &str, cell_id: u32) -> Result<EstablishedS11>;
    fn modify(&mut self, session: &EstablishedS11, enb: Fteid) -> Result<()>;
    fn delete(&mut self, session: &EstablishedS11) -> Result<()>;
}
fn map<T>(r: icell_gtpv2c::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Bearer)
}
pub fn qualified_apn(apn: &str, p: &Profile) -> String {
    format!("{apn}.mnc{:0>3}.mcc{}.gprs", p.plmn.mnc(), p.plmn.mcc())
}
pub struct UdpBearer {
    socket: UdpSocket,
    peer: SocketAddrV4,
    pgw: Ipv4Addr,
    mme: Fteid,
    sequence: u32,
}
impl UdpBearer {
    pub fn new(local: SocketAddrV4, peer: SocketAddrV4, pgw: Ipv4Addr) -> Result<Self> {
        if !local.ip().is_loopback()
            || !peer.ip().is_loopback()
            || !pgw.is_loopback()
            || peer.port() == 0
        {
            return Err(Error::Config);
        }
        let socket = UdpSocket::bind(local).map_err(|_| Error::Bearer)?;
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| Error::Bearer)?;
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| Error::Bearer)?;
        let mut seed = [0; 4];
        getrandom::getrandom(&mut seed).map_err(|_| Error::RandomUnavailable)?;
        let teid = u32::from_be_bytes(seed).max(1);
        Ok(Self {
            socket,
            peer,
            pgw,
            mme: Fteid {
                interface_type: 10,
                teid,
                ipv4: local.ip().octets(),
            },
            sequence: 1,
        })
    }
    fn roundtrip(
        &mut self,
        kind: MessageType,
        teid: u32,
        ies: Vec<Ie>,
    ) -> Result<(Packet, Packet)> {
        let seq = self.sequence;
        self.sequence = self
            .sequence
            .checked_add(1)
            .filter(|v| *v < 1 << 24)
            .ok_or(Error::Bearer)?;
        let req = Packet {
            message_type: kind,
            teid,
            sequence: seq,
            ies,
        };
        map(req.validate_s11())?;
        let wire = map(req.encode())?;
        if self
            .socket
            .send_to(&wire, self.peer)
            .map_err(|_| Error::Bearer)?
            != wire.len()
        {
            return Err(Error::Bearer);
        }
        let mut b = [0; icell_gtpv2c::MAX_PACKET + 1];
        let (n, source) = self.socket.recv_from(&mut b).map_err(|_| Error::Bearer)?;
        if source != std::net::SocketAddr::V4(self.peer) {
            return Err(Error::Bearer);
        }
        let resp = map(Packet::decode(&b[..n]))?;
        map(resp.validate_s11())?;
        if kind.response() != Some(resp.message_type)
            || resp.teid != self.mme.teid
            || resp.sequence != seq
            || map(resp.ie(2, 0).ok_or(Error::Bearer)?.as_cause())? != 16
        {
            return Err(Error::Bearer);
        }
        Ok((req, resp))
    }
}
impl BearerBackend for UdpBearer {
    fn create(&mut self, p: &Profile, apn: &str, cell_id: u32) -> Result<EstablishedS11> {
        let name = qualified_apn(apn, p);
        let ies = vec![
            map(Ie::imsi(p.imsi.imsi()))?,
            map(Ie::rat_eutran())?,
            map(Ie::serving_network(&p.plmn))?,
            map(Ie::uli_tai_ecgi(&p.plmn, p.tac, cell_id))?,
            map(Ie::fteid(0, self.mme))?,
            map(Ie::fteid(
                1,
                Fteid {
                    interface_type: 7,
                    teid: 0,
                    ipv4: self.pgw.octets(),
                },
            ))?,
            map(Ie::apn(&name))?,
            map(Ie::selection_mode(0))?,
            map(Ie::pdn_ipv4())?,
            map(Ie::paa_ipv4([0; 4]))?,
            map(Ie::apn_restriction(0))?,
            map(Ie::ambr(1000, 1000))?,
            map(Ie::bearer(vec![
                map(Ie::ebi(5))?,
                map(Ie::bearer_qos_non_gbr(9, 9))?,
            ]))?,
        ];
        let (req, resp) = self.roundtrip(MessageType::CreateSessionRequest, 0, ies)?;
        let s = map(EstablishedS11::from_exchange(&req, &resp))?;
        if !Ipv4Addr::from(s.sgw_s1_user.ipv4).is_loopback()
            || !Ipv4Addr::from(s.sgw_control.ipv4).is_loopback()
        {
            return Err(Error::Bearer);
        }
        Ok(s)
    }
    fn modify(&mut self, s: &EstablishedS11, enb: Fteid) -> Result<()> {
        if enb.interface_type != 0 || !Ipv4Addr::from(enb.ipv4).is_loopback() {
            return Err(Error::Scope);
        }
        let (_, r) = self.roundtrip(
            MessageType::ModifyBearerRequest,
            s.sgw_control.teid,
            vec![map(Ie::bearer(vec![
                map(Ie::ebi(s.ebi))?,
                map(Ie::fteid(0, enb))?,
            ]))?],
        )?;
        let g = map(r.ie(93, 0).ok_or(Error::Bearer)?.children())?;
        if map(g
            .iter()
            .find(|i| i.kind == 73)
            .ok_or(Error::Bearer)?
            .as_ebi())?
            != s.ebi
            || map(g
                .iter()
                .find(|i| i.kind == 87 && i.instance == 0)
                .ok_or(Error::Bearer)?
                .as_fteid())?
                != s.sgw_s1_user
        {
            return Err(Error::Bearer);
        }
        Ok(())
    }
    fn delete(&mut self, s: &EstablishedS11) -> Result<()> {
        self.roundtrip(
            MessageType::DeleteSessionRequest,
            s.sgw_control.teid,
            vec![map(Ie::ebi(s.ebi))?, map(Ie::delete_forward_indication())?],
        )?;
        Ok(())
    }
}
