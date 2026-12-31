//! Independent bounded SMF. Internal authenticated framed JSON over explicit
//! loopback TCP; not standardized Nsmf SBI or a production secure transport.
#![forbid(unsafe_code)]
use icell_identity::Supi;
use icell_pfcp_session as pfcp;
use icell_session::{Authorization, DnnPolicy, Manager, RanPeer, Resources, SessionKey, Slice};
use icell_upf::client::Client as PfcpClient;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
const MAX: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(3);
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Invalid,
    Denied,
    State,
    Codec,
    Session(icell_session::Error),
    Pfcp(icell_upf::Error),
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SMF: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<icell_session::Error> for Error {
    fn from(e: icell_session::Error) -> Self {
        Self::Session(e)
    }
}
impl From<icell_upf::Error> for Error {
    fn from(e: icell_upf::Error) -> Self {
        Self::Pfcp(e)
    }
}
type Result<T> = core::result::Result<T, Error>;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddrV4,
    pub cp: SocketAddrV4,
    pub up: SocketAddrV4,
    pub upf_n3: Ipv4Addr,
    pub ran_n3: Ipv4Addr,
    pub ue_pool: Ipv4Addr,
    pub ue_prefix: u8,
    pub subscribers: Vec<String>,
    pub dnn: String,
    pub sst: u8,
    pub max_sessions: usize,
    pub recovery_timestamp: u32,
}
pub struct Token(Zeroizing<String>);
impl Token {
    pub fn new(s: String) -> Result<Self> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid);
        }
        Ok(Self(Zeroizing::new(s)))
    }
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::symlink_metadata(path)?;
            if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.len() > 65 {
                return Err(Error::Invalid);
            }
        }
        let mut value = Zeroizing::new(std::fs::read_to_string(path)?);
        if value.ends_with('\n') {
            value.pop();
        }
        Self::new(std::mem::take(&mut *value))
    }
    fn matches(&self, value: &str) -> bool {
        value.len() == 64 && bool::from(value.as_bytes().ct_eq(self.0.as_bytes()))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepare {
    pub imsi: String,
    pub psi: u8,
    pub dnn: String,
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub id: u64,
    pub imsi: String,
    pub psi: u8,
    pub ue_ipv4: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub upf_teid: u32,
    pub qfi: u8,
    pub five_qi: u8,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Prepare {
        request: Prepare,
    },
    Confirm {
        lease: Lease,
        ran_ip: Ipv4Addr,
        ran_teid: u32,
        qfi: u8,
    },
    Release {
        lease: Lease,
    },
    Heartbeat,
    ReleaseAssociation,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    token: String,
    request: Request,
}
impl Drop for Envelope {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Prepared { lease: Lease },
    Accepted,
    Denied,
}
struct Entry {
    lease: Lease,
    key: SessionKey,
    seid: u64,
    active: bool,
}
pub struct Service {
    cfg: Config,
    manager: Manager,
    policies: HashMap<Supi, Authorization>,
    client: Option<PfcpClient>,
    entries: BTreeMap<u64, Entry>,
    next_id: u64,
    allocated_in_epoch: u16,
}
impl Service {
    pub fn new(cfg: Config) -> Result<Self> {
        if !cfg.bind.ip().is_loopback()
            || !cfg.cp.ip().is_loopback()
            || !cfg.up.ip().is_loopback()
            || !cfg.upf_n3.is_loopback()
            || !cfg.ran_n3.is_loopback()
            || cfg.max_sessions == 0
            || cfg.max_sessions > 128
            || cfg.subscribers.is_empty()
            || cfg.subscribers.len() > 128
            || !cfg.ue_pool.is_private()
        {
            return Err(Error::Invalid);
        }
        let policy = DnnPolicy::new(
            &cfg.dnn,
            Slice {
                sst: cfg.sst,
                sd: None,
            },
            if cfg.dnn == "ims" { 5 } else { 9 },
        )?;
        let mut policies = HashMap::new();
        for s in &cfg.subscribers {
            if !s.starts_with("999") && !s.starts_with("001") {
                return Err(Error::Denied);
            }
            let supi = Supi::from_imsi(s).map_err(|_| Error::Denied)?;
            if policies
                .insert(
                    supi.clone(),
                    Authorization::from_trusted_policy(supi, policy.clone()),
                )
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        let next_id = (u64::from(cfg.recovery_timestamp) << 32) | 1;
        // Scoped restart epoch partitions 32-bit TEID into a 24-bit epoch
        // tag and an 8-bit monotonic allocation range. Do not reuse a tag
        // while stale traffic could exist; production needs durable allocation.
        let first_teid = ((cfg.recovery_timestamp & 0x00ff_ffff) << 8) | 1;
        let manager =
            Manager::new_seeded(cfg.ue_pool, cfg.ue_prefix, cfg.max_sessions, first_teid)?;
        // New startup association clears stale UPF sessions. Recovery timestamp
        // must be explicitly advanced across test restarts, not reused blindly.
        let client = Some(PfcpClient::connect(cfg.cp, cfg.up, cfg.recovery_timestamp)?);
        Ok(Self {
            cfg,
            manager,
            policies,
            client,
            entries: BTreeMap::new(),
            next_id,
            allocated_in_epoch: 0,
        })
    }
    fn client(&mut self) -> Result<&mut PfcpClient> {
        if self.client.is_none() {
            self.client = Some(PfcpClient::connect(
                self.cfg.cp,
                self.cfg.up,
                self.cfg.recovery_timestamp,
            )?);
        }
        self.client.as_mut().ok_or(Error::State)
    }
    fn prepare(&mut self, r: Prepare) -> Result<Lease> {
        if self.allocated_in_epoch >= 255 {
            return Err(Error::State);
        }
        let supi = Supi::from_imsi(&r.imsi).map_err(|_| Error::Denied)?;
        let authorization = self.policies.get(&supi).ok_or(Error::Denied)?;
        let key = SessionKey::new(supi, r.psi)?;
        let resources = self.manager.prepare(
            key.clone(),
            &r.dnn,
            Slice {
                sst: r.sst,
                sd: r.sd,
            },
            authorization,
        )?;
        let id = self.next_id;
        let Some(next) = id.checked_add(1).filter(|next| next >> 32 == id >> 32) else {
            self.manager.release(&key);
            return Err(Error::State);
        };
        self.next_id = next;
        self.allocated_in_epoch += 1;
        let rules = drop_rules(resources, self.cfg.upf_n3);
        let result = self.client().and_then(|c| {
            c.establish(u64::from(resources.upf_teid), rules)
                .map_err(Error::from)
        });
        let seid = match result {
            Ok(seid) => seid,
            Err(e) => {
                self.manager.release(&key);
                return Err(e);
            }
        };
        let lease = Lease {
            id,
            imsi: r.imsi,
            psi: r.psi,
            ue_ipv4: resources.ue_ipv4,
            gateway: resources.gateway,
            upf_teid: resources.upf_teid,
            qfi: resources.default_qfi,
            five_qi: resources.default_five_qi,
        };
        self.entries.insert(
            id,
            Entry {
                lease: lease.clone(),
                key,
                seid,
                active: false,
            },
        );
        Ok(lease)
    }
    fn confirm(&mut self, lease: Lease, ran_ip: Ipv4Addr, ran_teid: u32, qfi: u8) -> Result<()> {
        let entry = self.entries.get(&lease.id).ok_or(Error::State)?;
        if entry.lease != lease
            || entry.active
            || ran_ip != self.cfg.ran_n3
            || ran_teid == 0
            || qfi != entry.lease.qfi
        {
            return Err(Error::Denied);
        }
        let seid = entry.seid;
        let key = entry.key.clone();
        let ran = RanPeer {
            ip: ran_ip,
            teid: ran_teid,
        };
        if let Err(e) = self
            .client()
            .and_then(|c| c.modify(seid, forward(ran)).map_err(Error::from))
        {
            let _ = self.release(lease);
            return Err(e);
        }
        if let Err(e) = self.manager.activate(&key, ran) {
            let _ = self.release(lease);
            return Err(e.into());
        }
        self.entries.get_mut(&lease.id).ok_or(Error::State)?.active = true;
        Ok(())
    }
    fn release(&mut self, lease: Lease) -> Result<()> {
        if self.entries.get(&lease.id).is_none_or(|e| e.lease != lease) {
            return Err(Error::Denied);
        }
        let entry = self.entries.remove(&lease.id).ok_or(Error::State)?;
        self.manager.release(&entry.key);
        self.client
            .as_mut()
            .ok_or(Error::State)?
            .delete(entry.seid)?;
        Ok(())
    }
    fn heartbeat(&mut self) -> Result<()> {
        if let Some(c) = self.client.as_mut() {
            if let Err(e) = c.heartbeat() {
                for (_, entry) in std::mem::take(&mut self.entries) {
                    self.manager.release(&entry.key);
                }
                self.client = None;
                return Err(e.into());
            }
        }
        Ok(())
    }
    fn handle(&mut self, r: Request) -> Result<Reply> {
        match r {
            Request::Prepare { request } => Ok(Reply::Prepared {
                lease: self.prepare(request)?,
            }),
            Request::Confirm {
                lease,
                ran_ip,
                ran_teid,
                qfi,
            } => {
                self.confirm(lease, ran_ip, ran_teid, qfi)?;
                Ok(Reply::Accepted)
            }
            Request::Release { lease } => {
                self.release(lease)?;
                Ok(Reply::Accepted)
            }
            Request::Heartbeat => {
                self.heartbeat()?;
                Ok(Reply::Accepted)
            }
            Request::ReleaseAssociation => {
                if !self.entries.is_empty() {
                    return Err(Error::State);
                }
                if let Some(mut c) = self.client.take() {
                    c.release()?;
                }
                Ok(Reply::Accepted)
            }
        }
    }
    pub fn serve(mut self, token: Token) -> Result<()> {
        let listener = TcpListener::bind(self.cfg.bind)?;
        listener.set_nonblocking(true)?;
        println!("iCell independent SMF ready at {}", listener.local_addr()?);
        let mut last_heartbeat = Instant::now();
        loop {
            if last_heartbeat.elapsed() >= Duration::from_secs(2) {
                let _ = self.heartbeat();
                last_heartbeat = Instant::now();
            }
            match listener.accept() {
                Ok((mut stream, source)) => {
                    if !source.ip().is_loopback() {
                        continue;
                    }
                    stream.set_read_timeout(Some(DEADLINE))?;
                    stream.set_write_timeout(Some(DEADLINE))?;
                    let received = read::<Envelope>(&mut stream);
                    let reply = match received {
                        Ok(mut env) if token.matches(&env.token) => {
                            let req = std::mem::replace(&mut env.request, Request::Heartbeat);
                            self.handle(req).unwrap_or(Reply::Denied)
                        }
                        _ => Reply::Denied,
                    };
                    if write(&mut stream, &reply).is_ok() {
                        println!(
                            "SMF response {:?}; sessions pending/active {}",
                            match reply {
                                Reply::Prepared { .. } => "prepared",
                                Reply::Accepted => "accepted",
                                Reply::Denied => "denied",
                            },
                            self.entries.len()
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}
fn drop_rules(r: Resources, upf: Ipv4Addr) -> pfcp::Rules {
    let qfi = Some(r.default_qfi);
    pfcp::Rules {
        pdrs: vec![
            pfcp::Pdr {
                id: 1,
                precedence: 100,
                pdi: pfcp::Pdi {
                    source: pfcp::Interface::Access,
                    fteid: Some(pfcp::FTeid {
                        teid: r.upf_teid,
                        ipv4: upf,
                    }),
                    ue: pfcp::UeAddress::Source(r.ue_ipv4),
                    qfi,
                },
                outer_removal: true,
                far_id: 1,
            },
            pfcp::Pdr {
                id: 2,
                precedence: 100,
                pdi: pfcp::Pdi {
                    source: pfcp::Interface::Core,
                    fteid: None,
                    ue: pfcp::UeAddress::Destination(r.ue_ipv4),
                    qfi,
                },
                outer_removal: false,
                far_id: 2,
            },
        ],
        fars: vec![
            pfcp::Far {
                id: 1,
                action: pfcp::Action::Drop,
            },
            pfcp::Far {
                id: 2,
                action: pfcp::Action::Drop,
            },
        ],
    }
}
fn forward(ran: RanPeer) -> Vec<pfcp::Change> {
    vec![
        pfcp::Change::UpdateFar(pfcp::Far {
            id: 1,
            action: pfcp::Action::Forward {
                destination: pfcp::Interface::Core,
                outer: None,
            },
        }),
        pfcp::Change::UpdateFar(pfcp::Far {
            id: 2,
            action: pfcp::Action::Forward {
                destination: pfcp::Interface::Access,
                outer: Some(pfcp::FTeid {
                    teid: ran.teid,
                    ipv4: ran.ip,
                }),
            },
        }),
    ]
}
fn write<T: Serialize>(stream: &mut TcpStream, v: &T) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(v).map_err(|_| Error::Codec)?);
    if bytes.is_empty() || bytes.len() > MAX {
        return Err(Error::Codec);
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    Ok(())
}
fn read<T: serde::de::DeserializeOwned>(stream: &mut TcpStream) -> Result<T> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX {
        return Err(Error::Codec);
    }
    let mut bytes = Zeroizing::new(vec![0; n]);
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Codec)
}
pub struct Client {
    addr: SocketAddrV4,
    token: Token,
}
impl Client {
    pub fn new(addr: SocketAddrV4, token: Token) -> Result<Self> {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self { addr, token })
    }
    fn request(&self, r: Request) -> Result<Reply> {
        let mut stream = TcpStream::connect_timeout(&self.addr.into(), DEADLINE)?;
        stream.set_read_timeout(Some(DEADLINE))?;
        stream.set_write_timeout(Some(DEADLINE))?;
        write(
            &mut stream,
            &Envelope {
                token: (*self.token.0).clone(),
                request: r,
            },
        )?;
        match read::<Reply>(&mut stream)? {
            Reply::Denied => Err(Error::Denied),
            ok => Ok(ok),
        }
    }
    pub fn prepare(&self, request: Prepare) -> Result<Lease> {
        match self.request(Request::Prepare { request })? {
            Reply::Prepared { lease } => Ok(lease),
            _ => Err(Error::State),
        }
    }
    fn accepted(&self, r: Request) -> Result<()> {
        match self.request(r)? {
            Reply::Accepted => Ok(()),
            _ => Err(Error::State),
        }
    }
    pub fn confirm(&self, lease: Lease, ran: RanPeer, qfi: u8) -> Result<()> {
        self.accepted(Request::Confirm {
            lease,
            ran_ip: ran.ip,
            ran_teid: ran.teid,
            qfi,
        })
    }
    pub fn release(&self, lease: Lease) -> Result<()> {
        self.accepted(Request::Release { lease })
    }
    pub fn heartbeat(&self) -> Result<()> {
        self.accepted(Request::Heartbeat)
    }
    pub fn release_association(&self) -> Result<()> {
        self.accepted(Request::ReleaseAssociation)
    }
}
