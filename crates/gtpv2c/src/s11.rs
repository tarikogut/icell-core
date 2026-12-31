//! Single IPv4 default bearer S11 MME/SGW control profile, TS29.274 Rel-8.
//! GTPv2-C bearer activation only; SGW/PGW allocation and teardown require S8.
use super::*;
impl Ie {
    /// S11 Delete Session request forwarding Operation Indication (OI).
    pub fn delete_forward_indication() -> Result<Self> {
        Self::new(77, 0, vec![8, 0])
    }
}
impl Packet {
    pub fn validate_s11(&self) -> Result<()> {
        self.encode()?;
        let i = &self.ies;
        match self.message_type {
            MessageType::CreateSessionRequest => {
                let f = [
                    (1, 0),
                    (71, 0),
                    (72, 0),
                    (79, 0),
                    (82, 0),
                    (83, 0),
                    (86, 0),
                    (87, 0),
                    (87, 1),
                    (93, 0),
                    (99, 0),
                    (127, 0),
                    (128, 0),
                ];
                require(i, &f)?;
                let mut a = f.to_vec();
                a.push((3, 0));
                allow(i, &a)?;
                if !full_apn(&get(i, 71, 0)?.as_apn()?) || get(i, 128, 0)?.value != [0] {
                    return Err(Error::Profile);
                }
                endpoint(get(i, 87, 0)?, 10)?;
                let pgw = get(i, 87, 1)?.as_fteid()?;
                if pgw.interface_type != 7 || pgw.teid != 0 {
                    return Err(Error::Profile);
                }
                let g = get(i, 93, 0)?.children()?;
                require(&g, &[(73, 0), (80, 0)])?;
                allow(&g, &[(73, 0), (80, 0)])?;
            }
            MessageType::CreateSessionResponse => {
                let c = get(i, 2, 0)?.as_cause()?;
                if c == 16 {
                    require(i, &[(2, 0), (87, 0), (87, 1), (79, 0), (127, 0), (93, 0)])?;
                    allow(
                        i,
                        &[
                            (2, 0),
                            (87, 0),
                            (87, 1),
                            (79, 0),
                            (127, 0),
                            (93, 0),
                            (72, 0),
                            (3, 0),
                        ],
                    )?;
                    endpoint(get(i, 87, 0)?, 11)?;
                    endpoint(get(i, 87, 1)?, 7)?;
                    let g = get(i, 93, 0)?.children()?;
                    require(&g, &[(73, 0), (2, 0), (87, 0), (87, 2)])?;
                    allow(&g, &[(73, 0), (2, 0), (87, 0), (87, 2), (80, 0), (94, 0)])?;
                    if get(&g, 2, 0)?.as_cause()? != 16 {
                        return Err(Error::Profile);
                    }
                    endpoint(get(&g, 87, 0)?, 1)?;
                    endpoint(get(&g, 87, 2)?, 5)?;
                } else if c >= 64 {
                    allow(i, &[(2, 0), (3, 0)])?;
                } else {
                    return Err(Error::Profile);
                }
            }
            MessageType::ModifyBearerRequest => {
                require(i, &[(93, 0)])?;
                allow(i, &[(93, 0), (86, 0), (3, 0)])?;
                let g = get(i, 93, 0)?.children()?;
                require(&g, &[(73, 0), (87, 0)])?;
                allow(&g, &[(73, 0), (87, 0)])?;
                endpoint(get(&g, 87, 0)?, 0)?;
            }
            MessageType::ModifyBearerResponse => {
                let c = get(i, 2, 0)?.as_cause()?;
                if c == 16 {
                    require(i, &[(2, 0), (93, 0)])?;
                    allow(i, &[(2, 0), (93, 0), (3, 0)])?;
                    let g = get(i, 93, 0)?.children()?;
                    require(&g, &[(73, 0), (2, 0), (87, 0)])?;
                    allow(&g, &[(73, 0), (2, 0), (87, 0)])?;
                    if get(&g, 2, 0)?.as_cause()? != 16 {
                        return Err(Error::Profile);
                    }
                    endpoint(get(&g, 87, 0)?, 1)?;
                } else if c >= 64 {
                    allow(i, &[(2, 0), (3, 0)])?;
                } else {
                    return Err(Error::Profile);
                }
            }
            MessageType::DeleteSessionRequest => {
                require(i, &[(73, 0), (77, 0)])?;
                allow(i, &[(73, 0), (77, 0), (86, 0), (3, 0)])?;
            }
            MessageType::DeleteSessionResponse => {
                let c = get(i, 2, 0)?.as_cause()?;
                if c != 16 && c < 64 {
                    return Err(Error::Profile);
                }
                allow(i, &[(2, 0), (3, 0)])?;
            }
        }
        Ok(())
    }
}
/// Validated S11 Create response carries both S1-U SGW and remote PGW endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EstablishedS11 {
    pub ebi: u8,
    pub paa: [u8; 4],
    pub mme_control: Fteid,
    pub sgw_control: Fteid,
    pub sgw_s1_user: Fteid,
    pub pgw_control: Fteid,
    pub pgw_user: Fteid,
}
impl EstablishedS11 {
    pub fn from_exchange(req: &Packet, resp: &Packet) -> Result<Self> {
        req.validate_s11()?;
        resp.validate_s11()?;
        let m = endpoint(get(&req.ies, 87, 0)?, 10)?;
        if req.message_type != MessageType::CreateSessionRequest
            || resp.message_type != MessageType::CreateSessionResponse
            || req.sequence != resp.sequence
            || resp.teid != m.teid
            || get(&resp.ies, 2, 0)?.as_cause()? != 16
        {
            return Err(Error::Correlation);
        }
        let rg = get(&req.ies, 93, 0)?.children()?;
        let sg = get(&resp.ies, 93, 0)?.children()?;
        let ebi = get(&rg, 73, 0)?.as_ebi()?;
        if get(&sg, 73, 0)?.as_ebi()? != ebi {
            return Err(Error::Correlation);
        }
        let paa = get(&resp.ies, 79, 0)?.as_paa_ipv4()?;
        let pgw_control = endpoint(get(&resp.ies, 87, 1)?, 7)?;
        if paa == [0; 4] || pgw_control.ipv4 != get(&req.ies, 87, 1)?.as_fteid()?.ipv4 {
            return Err(Error::Correlation);
        }
        Ok(Self {
            ebi,
            paa,
            mme_control: m,
            sgw_control: endpoint(get(&resp.ies, 87, 0)?, 11)?,
            sgw_s1_user: endpoint(get(&sg, 87, 0)?, 1)?,
            pgw_control,
            pgw_user: endpoint(get(&sg, 87, 2)?, 5)?,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    AwaitCreate,
    AwaitModify,
    Active,
    AwaitS8Delete,
    Closed,
}
/// Trusted orchestrator couples one MME S11 transaction to an accepted
/// S8 allocation. No automatic allocation, retry/replay or real peer auth.
/// S11 Delete response is only emitted after caller confirms S8 teardown.
pub struct SgwSession {
    imsi: String,
    apn: String,
    control: Fteid,
    s1_user: Fteid,
    s8: EstablishedS8,
    mme: Option<Fteid>,
    enb: Option<Fteid>,
    phase: Phase,
    delete_seq: Option<u32>,
    last_seq: Option<u32>,
}
impl SgwSession {
    pub fn new(
        imsi: &str,
        apn: &str,
        control: Fteid,
        s1_user: Fteid,
        s8: EstablishedS8,
    ) -> Result<Self> {
        Ie::imsi(imsi)?;
        Ie::apn(apn)?;
        if (!imsi.starts_with("001") && !imsi.starts_with("999"))
            || !full_apn(apn)
            || control.interface_type != 11
            || s1_user.interface_type != 1
            || s8.sgw_control.interface_type != 6
            || s8.sgw_user.interface_type != 4
            || s8.pgw_control.interface_type != 7
            || s8.pgw_user.interface_type != 5
            || s8.paa == [0; 4]
        {
            return Err(Error::Profile);
        }
        Ie::fteid(0, control)?;
        Ie::fteid(0, s1_user)?;
        Ie::ebi(s8.ebi)?;
        for f in [s8.sgw_control, s8.sgw_user, s8.pgw_control, s8.pgw_user] {
            if f.teid == 0 {
                return Err(Error::Profile);
            }
            Ie::fteid(0, f)?;
        }
        Ok(Self {
            imsi: imsi.into(),
            apn: apn.into(),
            control,
            s1_user,
            s8,
            mme: None,
            enb: None,
            phase: Phase::AwaitCreate,
            delete_seq: None,
            last_seq: None,
        })
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn enb_user(&self) -> Option<Fteid> {
        self.enb
    }
    pub fn create(&mut self, req: &Packet) -> Result<Packet> {
        req.validate_s11()?;
        if self.phase != Phase::AwaitCreate
            || req.message_type != MessageType::CreateSessionRequest
            || get(&req.ies, 1, 0)?.as_imsi()? != self.imsi
            || get(&req.ies, 71, 0)?.as_apn()? != self.apn
            || get(&req.ies, 87, 1)?.as_fteid()?.ipv4 != self.s8.pgw_control.ipv4
        {
            return Err(Error::Correlation);
        }
        let g = get(&req.ies, 93, 0)?.children()?;
        if get(&g, 73, 0)?.as_ebi()? != self.s8.ebi {
            return Err(Error::Correlation);
        }
        let requested = get(&req.ies, 79, 0)?.as_paa_ipv4()?;
        if requested != [0; 4] && requested != self.s8.paa {
            return Err(Error::Correlation);
        }
        let m = endpoint(get(&req.ies, 87, 0)?, 10)?;
        let resp = Packet {
            message_type: MessageType::CreateSessionResponse,
            teid: m.teid,
            sequence: req.sequence,
            ies: vec![
                Ie::cause(16)?,
                Ie::fteid(0, self.control)?,
                Ie::fteid(1, self.s8.pgw_control)?,
                Ie::paa_ipv4(self.s8.paa)?,
                Ie::apn_restriction(0)?,
                Ie::bearer(vec![
                    Ie::ebi(self.s8.ebi)?,
                    Ie::cause(16)?,
                    Ie::fteid(0, self.s1_user)?,
                    Ie::fteid(2, self.s8.pgw_user)?,
                ])?,
            ],
        };
        resp.validate_s11()?;
        self.mme = Some(m);
        self.phase = Phase::AwaitModify;
        self.last_seq = Some(req.sequence);
        Ok(resp)
    }
    pub fn modify(&mut self, req: &Packet) -> Result<Packet> {
        req.validate_s11()?;
        if self.phase != Phase::AwaitModify
            || req.message_type != MessageType::ModifyBearerRequest
            || req.teid != self.control.teid
            || self.last_seq == Some(req.sequence)
        {
            return Err(Error::Correlation);
        }
        let g = get(&req.ies, 93, 0)?.children()?;
        if get(&g, 73, 0)?.as_ebi()? != self.s8.ebi {
            return Err(Error::Correlation);
        }
        let enb = endpoint(get(&g, 87, 0)?, 0)?;
        let resp = Packet {
            message_type: MessageType::ModifyBearerResponse,
            teid: self.mme.ok_or(Error::Correlation)?.teid,
            sequence: req.sequence,
            ies: vec![
                Ie::cause(16)?,
                Ie::bearer(vec![
                    Ie::ebi(self.s8.ebi)?,
                    Ie::cause(16)?,
                    Ie::fteid(0, self.s1_user)?,
                ])?,
            ],
        };
        resp.validate_s11()?;
        self.enb = Some(enb);
        self.phase = Phase::Active;
        self.last_seq = Some(req.sequence);
        Ok(resp)
    }
    pub fn begin_delete(&mut self, req: &Packet) -> Result<()> {
        req.validate_s11()?;
        if !matches!(self.phase, Phase::AwaitModify | Phase::Active)
            || req.message_type != MessageType::DeleteSessionRequest
            || req.teid != self.control.teid
            || self.last_seq == Some(req.sequence)
            || get(&req.ies, 73, 0)?.as_ebi()? != self.s8.ebi
        {
            return Err(Error::Correlation);
        }
        self.delete_seq = Some(req.sequence);
        self.enb = None;
        self.phase = Phase::AwaitS8Delete;
        Ok(())
    }
    /// Require matching S8 Delete request/accepted response on the same PGW
    /// and SGW control TEIDs before progressing to closed S11 state.
    pub fn finish_delete(&mut self, req: &Packet, resp: &Packet) -> Result<Packet> {
        req.validate_s8()?;
        resp.validate_s8()?;
        if self.phase != Phase::AwaitS8Delete
            || req.message_type != MessageType::DeleteSessionRequest
            || resp.message_type != MessageType::DeleteSessionResponse
            || req.teid != self.s8.pgw_control.teid
            || resp.teid != self.s8.sgw_control.teid
            || req.sequence != resp.sequence
            || get(&req.ies, 73, 0)?.as_ebi()? != self.s8.ebi
            || get(&resp.ies, 2, 0)?.as_cause()? != 16
        {
            return Err(Error::Correlation);
        }
        let p = Packet {
            message_type: MessageType::DeleteSessionResponse,
            teid: self.mme.ok_or(Error::Correlation)?.teid,
            sequence: self.delete_seq.ok_or(Error::Correlation)?,
            ies: vec![Ie::cause(16)?],
        };
        p.validate_s11()?;
        self.phase = Phase::Closed;
        Ok(p)
    }
}
