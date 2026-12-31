#![forbid(unsafe_code)]
use icell_hss_diameter::EpsVector;
use icell_identity::{Plmn, Supi};
use icell_s1ap::{
    auth::MmeAuthentication, InitialUeMessage, SetupRequest, SetupResponse, UplinkNasTransport,
};
use std::io;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    SetupComplete,
    AuthenticationChallenge,
    SecurityModeCommand,
    SecurityVerified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Config,
    Setup,
    Authentication,
    Security,
    State,
    Scope,
    RandomUnavailable,
    SequenceExhausted,
    Codec,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MME authentication endpoint: {self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
pub struct Output {
    pub stream: u16,
    pub payload: Vec<u8>,
    pub status: Status,
}
#[derive(Clone)]
pub struct Profile {
    pub plmn: Plmn,
    pub enb_id: u32,
    pub tac: u16,
    pub mme_group: u16,
    pub mme_code: u8,
    pub relative_capacity: u8,
    pub imsi: Supi,
}
impl Profile {
    pub fn from_config(
        c: &icell_config::Config,
        enb_id: u32,
        mme_group: u16,
        mme_code: u8,
    ) -> Result<Self> {
        c.ensure_synthetic_subscriber().map_err(|_| Error::Config)?;
        let plmn = Plmn::new(&c.network.mcc, &c.network.mnc).map_err(|_| Error::Config)?;
        let imsi = Supi::from_imsi(&c.imsi()).map_err(|_| Error::Config)?;
        if enb_id >= 1 << 20 || c.network.tac > u16::MAX as u32 {
            return Err(Error::Config);
        }
        Ok(Self {
            plmn,
            enb_id,
            tac: c.network.tac as u16,
            mme_group,
            mme_code,
            relative_capacity: c.network.relative_capacity,
            imsi,
        })
    }
}
pub struct Mme {
    profile: Profile,
    key: Zeroizing<[u8; 16]>,
    opc: Zeroizing<[u8; 16]>,
    sqn: u64,
    state: Stage,
    ue_stream: Option<u16>,
    auth: Option<MmeAuthentication>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Setup,
    Initial,
    Res,
    Smc,
    Verified,
    Failed,
}
impl Mme {
    pub fn new(profile: Profile, key: [u8; 16], opc: [u8; 16], sqn: u64) -> Result<Self> {
        let key = Zeroizing::new(key);
        let opc = Zeroizing::new(opc);
        if !matches!(profile.plmn.mcc(), "001" | "999")
            || profile.enb_id >= 1 << 20
            || profile.imsi.imsi().len() != 15
            || !profile.imsi.imsi().starts_with(&format!(
                "{}{}",
                profile.plmn.mcc(),
                profile.plmn.mnc()
            ))
            || sqn >= 1 << 48
        {
            return Err(Error::Config);
        }
        Ok(Self {
            profile,
            key,
            opc,
            sqn,
            state: Stage::Setup,
            ue_stream: None,
            auth: None,
        })
    }
    fn vector(&mut self) -> Result<EpsVector> {
        if self.sqn >= ((1u64 << 48) - 1) {
            return Err(Error::SequenceExhausted);
        }
        self.sqn += 1;
        let sqn: [u8; 6] = self.sqn.to_be_bytes()[2..].try_into().unwrap();
        let mut rand = [0; 16];
        getrandom::getrandom(&mut rand).map_err(|_| Error::RandomUnavailable)?;
        let amf = [0x80, 0];
        let m = icell_aka::milenage(&self.key, &self.opc, &rand, &sqn, &amf);
        let autn = icell_aka::autn(&sqn, &amf, &m);
        let kasme = icell_eps_security::derive_kasme(
            &m.ck,
            &m.ik,
            self.profile.plmn.mcc(),
            self.profile.plmn.mnc(),
            autn[..6].try_into().unwrap(),
        )
        .map_err(|_| Error::Security)?;
        Ok(EpsVector {
            rand,
            xres: m.res,
            autn,
            kasme,
        })
    }
    pub fn verified(&self) -> bool {
        self.state == Stage::Verified
            && self
                .auth
                .as_ref()
                .is_some_and(MmeAuthentication::authenticated)
    }
    pub fn handle(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        let result = self.inner(stream, wire);
        if result.is_err() {
            self.state = Stage::Failed;
            self.auth = None;
            self.key.zeroize();
            self.opc.zeroize();
        }
        result
    }
    fn inner(&mut self, stream: u16, wire: &[u8]) -> Result<Output> {
        match self.state {
            Stage::Setup => {
                if stream != 0 {
                    return Err(Error::Scope);
                }
                let req = SetupRequest::decode(wire).map_err(|_| Error::Codec)?;
                if req.plmn != self.profile.plmn
                    || req.enb_id != self.profile.enb_id
                    || req.tac != self.profile.tac
                {
                    return Err(Error::Setup);
                }
                let resp = SetupResponse {
                    plmn: self.profile.plmn.clone(),
                    group_id: self.profile.mme_group,
                    mme_code: self.profile.mme_code,
                    capacity: self.profile.relative_capacity,
                }
                .encode()
                .map_err(|_| Error::Codec)?;
                self.state = Stage::Initial;
                Ok(Output {
                    stream,
                    payload: resp,
                    status: Status::SetupComplete,
                })
            }
            Stage::Initial => {
                if stream == 0 {
                    return Err(Error::Scope);
                }
                let req = InitialUeMessage::decode(wire).map_err(|_| Error::Codec)?;
                if req.location.tai_plmn != self.profile.plmn
                    || req.location.cgi_plmn != self.profile.plmn
                    || req.location.tac != self.profile.tac
                    || req.location.cell_id >> 8 != self.profile.enb_id
                    || icell_s1ap::auth::imsi_from_attach(&req.nas)
                        .map_err(|_| Error::Authentication)?
                        != self.profile.imsi
                {
                    return Err(Error::Scope);
                }
                let mut v = self.vector()?;
                let result = MmeAuthentication::begin_authentication_only(
                    req,
                    1,
                    &self.profile.imsi,
                    &self.profile.plmn,
                    1,
                    &v,
                );
                v.rand.zeroize();
                v.xres.zeroize();
                v.autn.zeroize();
                v.kasme.zeroize();
                let (auth, challenge) = result.map_err(|_| Error::Authentication)?;
                self.auth = Some(auth);
                self.ue_stream = Some(stream);
                self.state = Stage::Res;
                Ok(Output {
                    stream,
                    payload: challenge.encode().map_err(|_| Error::Codec)?,
                    status: Status::AuthenticationChallenge,
                })
            }
            Stage::Res => {
                if Some(stream) != self.ue_stream {
                    return Err(Error::Scope);
                }
                let up = UplinkNasTransport::decode(wire).map_err(|_| Error::Codec)?;
                let smc = self
                    .auth
                    .as_mut()
                    .ok_or(Error::State)?
                    .receive_res(up)
                    .map_err(|_| Error::Authentication)?;
                self.state = Stage::Smc;
                Ok(Output {
                    stream,
                    payload: smc.encode().map_err(|_| Error::Codec)?,
                    status: Status::SecurityModeCommand,
                })
            }
            Stage::Smc => {
                if Some(stream) != self.ue_stream {
                    return Err(Error::Scope);
                }
                let up = UplinkNasTransport::decode(wire).map_err(|_| Error::Codec)?;
                self.auth
                    .as_mut()
                    .ok_or(Error::State)?
                    .receive_smc_complete(up)
                    .map_err(|_| Error::Security)?;
                self.state = Stage::Verified;
                self.key.zeroize();
                self.opc.zeroize();
                if !self.verified() {
                    return Err(Error::State);
                }
                Ok(Output {
                    stream,
                    payload: Vec::new(),
                    status: Status::SecurityVerified,
                })
            }
            _ => Err(Error::State),
        }
    }
}
pub fn read_credential(name: &str) -> io::Result<Zeroizing<[u8; 16]>> {
    let s = Zeroizing::new(
        std::env::var(name)
            .map_err(|_| io::Error::other("missing explicit synthetic SIM credential"))?,
    );
    if s.len() != 32 || !s.is_ascii() {
        return Err(io::Error::other("invalid synthetic SIM credential"));
    }
    let mut key = Zeroizing::new([0; 16]);
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::other("invalid synthetic SIM credential"))?;
    }
    Ok(key)
}
