#![forbid(unsafe_code)]
//! Gx/Rx policy messages over trusted, transport-authenticated ingress.
use diameter::{parse_avps, Avp, Header, Message};
use icell_pcf::{PolicyEngine, PolicyUpdate, Profile, SmPolicyContextData, VoiceGrant};
use std::{collections::BTreeMap, net::Ipv4Addr};

pub const GX: u32 = 16_777_238;
pub const RX: u32 = 16_777_236;
const CCR: u32 = 272;
const AAR: u32 = 265;
const V: u32 = 10_415;
const SID: u32 = 263;
const OH: u32 = 264;
const OR: u32 = 296;
const DR: u32 = 283;
const AA: u32 = 258;
const RC: u32 = 268;
const TYPE: u32 = 416;
const NUM: u32 = 415;
const SUB: u32 = 443;
const SUB_TYPE: u32 = 450;
const SUB_DATA: u32 = 444;
const APN: u32 = 30;
const IP: u32 = 8;
const QCI: u32 = 1028;
const DEF_QOS: u32 = 1049;
const QOS: u32 = 1016;
const AMBR_UL: u32 = 1041;
const AMBR_DL: u32 = 1040;
const INSTALL: u32 = 1001;
const DEF: u32 = 1003;
const RULE_NAME: u32 = 1005;
const FLOW: u32 = 507;
const MEDIA: u32 = 517;
const MEDIA_NUM: u32 = 518;
const MEDIA_TYPE: u32 = 520;
const MEDIA_SUB: u32 = 519;
const FLOW_NUM: u32 = 509;
const UL: u32 = 516;
const DL: u32 = 515;
const GBR_UL: u32 = 1026;
const GBR_DL: u32 = 1025;
const LIMIT: usize = 64;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Unsupported,
    UnknownSession,
    Conflict,
    Capacity,
}
/// The trusted transport caller, NOT the remote message, supplies this role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingress {
    AuthenticatedPcef,
    AuthenticatedAf,
}
#[derive(Clone)]
pub struct Binding {
    pub profile: Profile,
    pub ue_ip: Ipv4Addr,
    pub pdu_id: u8,
    pub media: Option<VoiceGrant>,
}
struct State {
    policy_id: String,
    supi: String,
    ip: Ipv4Addr,
    last: u32,
    voice: Option<VoiceGrant>,
    af_session: Option<String>,
}
pub struct Pcrf {
    engine: PolicyEngine,
    bindings: BTreeMap<(String, String), Binding>,
    sessions: BTreeMap<String, State>,
}
#[derive(Clone)]
struct Field {
    code: u32,
    vendor: Option<u32>,
    data: Vec<u8>,
}
fn field(code: u32, vendor: Option<u32>, data: impl AsRef<[u8]>) -> Field {
    Field {
        code,
        vendor,
        data: data.as_ref().to_vec(),
    }
}
fn integer(code: u32, vendor: Option<u32>, n: u32) -> Field {
    field(code, vendor, n.to_be_bytes())
}
fn encode(header: Header, fields: &[Field]) -> Result<Vec<u8>, Error> {
    Message {
        header,
        avps: fields
            .iter()
            .map(|f| Avp {
                code: f.code,
                mandatory: true,
                vendor: f.vendor,
                data: &f.data,
            })
            .collect(),
    }
    .encode()
    .map_err(|_| Error::Invalid)
}
fn grouped(code: u32, vendor: Option<u32>, fields: &[Field]) -> Result<Field, Error> {
    let raw = encode(
        Header {
            flags: 0xC0,
            command: CCR,
            application: GX,
            hop_by_hop: 1,
            end_to_end: 1,
        },
        fields,
    )?;
    Ok(field(code, vendor, &raw[20..]))
}
fn get<'a>(avps: &[Avp<'a>], code: u32, vendor: Option<u32>) -> Result<&'a [u8], Error> {
    let mut i = avps.iter().filter(|a| a.code == code && a.vendor == vendor);
    let first = i.next().ok_or(Error::Invalid)?;
    if i.next().is_some() {
        return Err(Error::Invalid);
    }
    Ok(first.data)
}
fn get_u32(a: &[Avp<'_>], code: u32, v: Option<u32>) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        get(a, code, v)?.try_into().map_err(|_| Error::Invalid)?,
    ))
}
fn text<'a>(a: &[Avp<'a>], code: u32, v: Option<u32>) -> Result<&'a str, Error> {
    let raw = get(a, code, v)?;
    if raw.is_empty() || raw.len() > 200 || !raw.iter().all(|c| c.is_ascii_graphic() || *c == b' ')
    {
        return Err(Error::Invalid);
    }
    std::str::from_utf8(raw).map_err(|_| Error::Invalid)
}
fn parsed<'a>(a: &[Avp<'a>], code: u32, v: Option<u32>) -> Result<Vec<Avp<'a>>, Error> {
    parse_avps(get(a, code, v)?).map_err(|_| Error::Invalid)
}
fn known(a: &[Avp<'_>], base: &[u32], vendor: &[u32]) -> Result<(), Error> {
    if a.iter().any(|a| match a.vendor {
        None => !base.contains(&a.code),
        Some(V) => !vendor.contains(&a.code),
        _ => true,
    }) {
        Err(Error::Unsupported)
    } else {
        Ok(())
    }
}
fn ip(a: &[Avp<'_>]) -> Result<Ipv4Addr, Error> {
    Ok(Ipv4Addr::from(
        <[u8; 4]>::try_from(get(a, IP, None)?).map_err(|_| Error::Invalid)?,
    ))
}
fn rate(v: &serde_json::Value) -> Result<u32, Error> {
    v.as_str()
        .and_then(|s| s.strip_suffix(" bps"))
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Invalid)
}
fn default_qos(decision: &serde_json::Value) -> Result<Vec<Field>, Error> {
    let s = &decision["sessRules"]["session"];
    let qci = s["authDefQos"]["5qi"].as_u64().ok_or(Error::Invalid)? as u32;
    Ok(vec![
        grouped(DEF_QOS, Some(V), &[integer(QCI, Some(V), qci)])?,
        grouped(
            QOS,
            Some(V),
            &[
                integer(AMBR_UL, Some(V), rate(&s["authSessAmbr"]["uplink"])?),
                integer(AMBR_DL, Some(V), rate(&s["authSessAmbr"]["downlink"])?),
            ],
        )?,
    ])
}
fn voice_rule(decision: &serde_json::Value) -> Result<Option<Field>, Error> {
    let Some(p) = decision.get("pccRules").and_then(|p| p.get("voice-media")) else {
        return Ok(None);
    };
    if p.is_null() {
        return Ok(Some(grouped(
            1002,
            Some(V),
            &[field(RULE_NAME, Some(V), b"voice-media")],
        )?));
    }
    let qos = &decision["qosDecs"]["voice-media"];
    let f = p["flowInfos"][0]["flowDescription"]
        .as_str()
        .ok_or(Error::Invalid)?;
    let q = grouped(
        QOS,
        Some(V),
        &[
            integer(QCI, Some(V), 1),
            integer(GBR_UL, Some(V), rate(&qos["gbrUl"])?),
            integer(GBR_DL, Some(V), rate(&qos["gbrDl"])?),
            integer(UL, Some(V), rate(&qos["maxbrUl"])?),
            integer(DL, Some(V), rate(&qos["maxbrDl"])?),
        ],
    )?;
    let def = grouped(
        DEF,
        Some(V),
        &[
            field(RULE_NAME, Some(V), b"voice-media"),
            grouped(1058, Some(V), &[field(FLOW, Some(V), f.as_bytes())])?,
            q,
            integer(1010, Some(V), 100),
        ],
    )?;
    Ok(Some(grouped(INSTALL, Some(V), &[def])?))
}
impl Default for Pcrf {
    fn default() -> Self {
        Self::new()
    }
}
impl Pcrf {
    pub fn new() -> Self {
        Self {
            engine: PolicyEngine::new(),
            bindings: BTreeMap::new(),
            sessions: BTreeMap::new(),
        }
    }
    pub fn provision(&mut self, b: Binding) -> Result<(), Error> {
        if self.bindings.len() >= LIMIT {
            return Err(Error::Capacity);
        }
        if b.ue_ip.octets()[..3] != [198, 51, 100]
            || b.pdu_id == 0
            || b.pdu_id > 15
            || self.bindings.values().any(|x| {
                x.ue_ip == b.ue_ip || (x.profile.supi == b.profile.supi && x.pdu_id == b.pdu_id)
            })
        {
            return Err(Error::Conflict);
        }
        let k = (b.profile.supi.clone(), b.profile.dnn.clone());
        if self.bindings.contains_key(&k) {
            return Err(Error::Conflict);
        }
        self.engine
            .provision(b.profile.clone())
            .map_err(|_| Error::Invalid)?;
        self.bindings.insert(k, b);
        Ok(())
    }
    /// Return an independent Diameter binary answer frame. An authenticated peer
    /// adapter must supply role; Origin-Host is checked too, never sole authentication.
    pub fn process(&mut self, raw: &[u8], ingress: Ingress) -> Result<Vec<u8>, Error> {
        let m = Message::parse(raw).map_err(|_| Error::Invalid)?;
        if !m.header.request() || m.header.flags & 0x40 == 0 {
            return Err(Error::Invalid);
        }
        let a = &m.avps;
        let sid = text(a, SID, None)?.to_owned();
        let app = get_u32(a, AA, None)?;
        if app != m.header.application {
            return Err(Error::Invalid);
        }
        let expected = match ingress {
            Ingress::AuthenticatedPcef => "pcef.test",
            Ingress::AuthenticatedAf => "pcscf.test",
        };
        if text(a, OH, None)? != expected
            || text(a, OR, None)? != "core.test"
            || text(a, DR, None)? != "core.test"
        {
            return Err(Error::Unauthorized);
        }
        let mut answer = vec![
            field(SID, None, sid.as_bytes()),
            field(OH, None, b"pcrf.test"),
            field(OR, None, b"core.test"),
            integer(AA, None, app),
        ];
        let result = match (app, m.header.command, ingress) {
            (GX, CCR, Ingress::AuthenticatedPcef) => {
                let t = get_u32(a, TYPE, None)?;
                let n = get_u32(a, NUM, None)?;
                answer.push(integer(TYPE, None, t));
                answer.push(integer(NUM, None, n));
                self.gx(a, &sid, t, n)
            }
            (RX, AAR, Ingress::AuthenticatedAf) => self.rx(a, &sid),
            _ => return Err(Error::Unsupported),
        };
        match result {
            Ok(mut fields) => {
                answer.push(integer(RC, None, 2001));
                answer.append(&mut fields)
            }
            Err(e) => {
                let code = match e {
                    Error::Unauthorized => 5003,
                    Error::UnknownSession => 5002,
                    Error::Capacity => 3004,
                    Error::Invalid | Error::Conflict => 5004,
                    Error::Unsupported => 5001,
                };
                answer.push(integer(RC, None, code));
            }
        }
        encode(
            Header {
                flags: 0x40,
                ..m.header
            },
            &answer,
        )
    }
    fn gx(&mut self, a: &[Avp<'_>], sid: &str, t: u32, n: u32) -> Result<Vec<Field>, Error> {
        match t {
            1 => {
                known(
                    a,
                    &[SID, OH, OR, DR, AA, TYPE, NUM, SUB, APN, IP],
                    &[1027, 1032],
                )?;
                if n != 0 || get_u32(a, 1027, Some(V))? != 5 || get_u32(a, 1032, Some(V))? != 1004 {
                    return Err(Error::Invalid);
                }
                if self.sessions.contains_key(sid) || self.sessions.len() >= LIMIT {
                    return Err(Error::Conflict);
                }
                let sub = parsed(a, SUB, None)?;
                known(&sub, &[SUB_TYPE, SUB_DATA], &[])?;
                if get_u32(&sub, SUB_TYPE, None)? != 1 {
                    return Err(Error::Invalid);
                }
                let subscriber = format!("imsi-{}", text(&sub, SUB_DATA, None)?);
                let apn = text(a, APN, None)?.to_owned();
                let b = self
                    .bindings
                    .get(&(subscriber.clone(), apn.clone()))
                    .ok_or(Error::Unauthorized)?
                    .clone();
                let ue = ip(a)?;
                if b.ue_ip != ue || self.sessions.values().any(|s| s.ip == ue) {
                    return Err(Error::Unauthorized);
                }
                let (policy_id, d) = self
                    .engine
                    .create(SmPolicyContextData {
                        supi: subscriber.clone(),
                        pdu_session_id: b.pdu_id,
                        pdu_session_type: "IPV4".into(),
                        dnn: apn,
                        notification_uri: "http://127.0.0.1:9/gx-notification".into(),
                        slice_info: b.profile.slice,
                        serving_network: b.profile.home,
                        invalid_supi: false,
                    })
                    .map_err(|_| Error::Unauthorized)?;
                let fields = default_qos(&d)?;
                self.sessions.insert(
                    sid.into(),
                    State {
                        policy_id,
                        supi: subscriber,
                        ip: ue,
                        last: 0,
                        voice: b.media,
                        af_session: None,
                    },
                );
                Ok(fields)
            }
            2 | 3 => {
                known(a, &[SID, OH, OR, DR, AA, TYPE, NUM], &[])?;
                let s = self.sessions.get(sid).ok_or(Error::UnknownSession)?;
                if s.last.checked_add(1) != Some(n) {
                    return Err(Error::Conflict);
                }
                let policy = s.policy_id.clone();
                if t == 3 {
                    self.engine
                        .delete(&policy)
                        .map_err(|_| Error::UnknownSession)?;
                    self.sessions.remove(sid);
                    return Ok(Vec::new());
                }
                let d = self
                    .engine
                    .update(
                        &policy,
                        PolicyUpdate {
                            rep_policy_ctrl_req_triggers: vec![],
                            serving_network: None,
                        },
                    )
                    .map_err(|_| Error::Unauthorized)?;
                let mut fields = default_qos(&d)?;
                if let Some(rule) = voice_rule(&d)? {
                    fields.push(rule);
                }
                self.sessions.get_mut(sid).unwrap().last = n;
                Ok(fields)
            }
            _ => Err(Error::Unsupported),
        }
    }
    fn rx(&mut self, a: &[Avp<'_>], sid: &str) -> Result<Vec<Field>, Error> {
        known(a, &[SID, OH, OR, DR, AA, IP], &[MEDIA])?;
        let ue = ip(a)?;
        let s = self
            .sessions
            .values_mut()
            .find(|s| s.ip == ue)
            .ok_or(Error::UnknownSession)?;
        let grant = s.voice.clone().ok_or(Error::Unauthorized)?;
        if s.af_session
            .as_ref()
            .is_some_and(|existing| existing != sid)
        {
            return Err(Error::Conflict);
        }
        let m = parsed(a, MEDIA, Some(V))?;
        known(&m, &[], &[MEDIA_NUM, MEDIA_TYPE, MEDIA_SUB, UL, DL])?;
        if get_u32(&m, MEDIA_NUM, Some(V))? != 1
            || get_u32(&m, MEDIA_TYPE, Some(V))? != 0
            || get_u32(&m, UL, Some(V))? != grant.gbr_ul
            || get_u32(&m, DL, Some(V))? != grant.gbr_dl
        {
            return Err(Error::Unauthorized);
        }
        let sub = parsed(&m, MEDIA_SUB, Some(V))?;
        known(&sub, &[], &[FLOW_NUM, FLOW])?;
        let expected = format!(
            "permit out 17 from {} {} to assigned",
            grant.remote_media, grant.udp_port
        );
        if get_u32(&sub, FLOW_NUM, Some(V))? != 1 || text(&sub, FLOW, Some(V))? != expected {
            return Err(Error::Unauthorized);
        }
        self.engine
            .authorize_voice(&s.policy_id, &s.supi, grant)
            .map_err(|_| Error::Unauthorized)?;
        s.af_session = Some(sid.to_owned());
        Ok(Vec::new())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_pcf::{Plmn, Snssai};
    fn header(app: u32, cmd: u32) -> Header {
        Header {
            flags: 0xC0,
            command: cmd,
            application: app,
            hop_by_hop: 17,
            end_to_end: 42,
        }
    }
    fn common(app: u32, id: &str, origin: &str) -> Vec<Field> {
        vec![
            field(SID, None, id),
            field(OH, None, origin),
            field(OR, None, "core.test"),
            field(DR, None, "core.test"),
            integer(AA, None, app),
        ]
    }
    fn ccr(t: u32, n: u32, initial: bool) -> Vec<u8> {
        let mut a = common(GX, "pcef.test;1", "pcef.test");
        a.extend([integer(TYPE, None, t), integer(NUM, None, n)]);
        if initial {
            a.extend([
                grouped(
                    SUB,
                    None,
                    &[
                        integer(SUB_TYPE, None, 1),
                        field(SUB_DATA, None, "001010000000001"),
                    ],
                )
                .unwrap(),
                field(APN, None, "ims"),
                field(IP, None, [198, 51, 100, 1]),
                integer(1027, Some(V), 5),
                integer(1032, Some(V), 1004),
            ]);
        }
        encode(header(GX, CCR), &a).unwrap()
    }
    fn aar(media_type: u32, port: u16) -> Vec<u8> {
        let mut a = common(RX, "pcscf.test;1", "pcscf.test");
        a.extend([
            field(IP, None, [198, 51, 100, 1]),
            grouped(
                MEDIA,
                Some(V),
                &[
                    integer(MEDIA_NUM, Some(V), 1),
                    integer(MEDIA_TYPE, Some(V), media_type),
                    integer(UL, Some(V), 64000),
                    integer(DL, Some(V), 64000),
                    grouped(
                        MEDIA_SUB,
                        Some(V),
                        &[
                            integer(FLOW_NUM, Some(V), 1),
                            field(
                                FLOW,
                                Some(V),
                                format!("permit out 17 from 192.0.2.10 {port} to assigned"),
                            ),
                        ],
                    )
                    .unwrap(),
                ],
            )
            .unwrap(),
        ]);
        encode(header(RX, AAR), &a).unwrap()
    }
    fn result(bytes: &[u8]) -> u32 {
        get_u32(&Message::parse(bytes).unwrap().avps, RC, None).unwrap()
    }
    #[test]
    fn actual_binary_gx_and_rx_qos_lifecycle() {
        let mut p = Pcrf::new();
        p.provision(Binding {
            profile: Profile {
                supi: "imsi-001010000000001".into(),
                dnn: "ims".into(),
                slice: Snssai { sst: 1, sd: None },
                home: Plmn {
                    mcc: "001".into(),
                    mnc: "01".into(),
                },
                visited: vec![],
                ambr_ul: 1000000,
                ambr_dl: 2000000,
                roaming_ambr_ul: 1000000,
                roaming_ambr_dl: 2000000,
                ims: true,
                voice: true,
                voice_roaming: false,
            },
            ue_ip: "198.51.100.1".parse().unwrap(),
            pdu_id: 1,
            media: Some(VoiceGrant {
                remote_media: "192.0.2.10".parse().unwrap(),
                udp_port: 4000,
                gbr_ul: 64000,
                gbr_dl: 64000,
            }),
        })
        .unwrap();
        assert_eq!(
            result(&p.process(&aar(0, 4000), Ingress::AuthenticatedAf).unwrap()),
            5002
        );
        let bytes = p
            .process(&ccr(1, 0, true), Ingress::AuthenticatedPcef)
            .unwrap();
        let ans = Message::parse(&bytes).unwrap();
        assert_eq!(ans.header.hop_by_hop, 17);
        assert_eq!(ans.header.end_to_end, 42);
        assert!(!ans.header.request());
        assert_eq!(result(&bytes), 2001);
        let qos = parsed(&ans.avps, DEF_QOS, Some(V)).unwrap();
        assert_eq!(get_u32(&qos, QCI, Some(V)).unwrap(), 5);
        assert_eq!(
            p.process(&aar(0, 4000), Ingress::AuthenticatedPcef),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            result(&p.process(&aar(1, 4000), Ingress::AuthenticatedAf).unwrap()),
            5003
        );
        assert_eq!(
            result(&p.process(&aar(0, 4001), Ingress::AuthenticatedAf).unwrap()),
            5003
        );
        assert_eq!(
            result(&p.process(&aar(0, 4000), Ingress::AuthenticatedAf).unwrap()),
            2001
        );
        assert_eq!(
            result(
                &p.process(&ccr(2, 2, false), Ingress::AuthenticatedPcef)
                    .unwrap()
            ),
            5004
        );
        let bytes = p
            .process(&ccr(2, 1, false), Ingress::AuthenticatedPcef)
            .unwrap();
        assert_eq!(result(&bytes), 2001);
        let m = Message::parse(&bytes).unwrap();
        let install = parsed(&m.avps, INSTALL, Some(V)).unwrap();
        let def = parsed(&install, DEF, Some(V)).unwrap();
        let qos = parsed(&def, QOS, Some(V)).unwrap();
        assert_eq!(get_u32(&qos, QCI, Some(V)).unwrap(), 1);
        assert_eq!(get_u32(&qos, GBR_UL, Some(V)).unwrap(), 64000);
        assert_eq!(
            result(
                &p.process(&ccr(3, 2, false), Ingress::AuthenticatedPcef)
                    .unwrap()
            ),
            2001
        );
        assert_eq!(
            result(&p.process(&aar(0, 4000), Ingress::AuthenticatedAf).unwrap()),
            5002
        );
    }
    #[test]
    fn frame_truncation_and_wrong_peer_are_rejected() {
        let mut p = Pcrf::new();
        let mut raw = ccr(1, 0, true);
        raw.pop();
        assert_eq!(
            p.process(&raw, Ingress::AuthenticatedPcef),
            Err(Error::Invalid)
        );
        assert_eq!(
            p.process(&ccr(1, 0, true), Ingress::AuthenticatedAf),
            Err(Error::Unauthorized)
        );
    }
}
