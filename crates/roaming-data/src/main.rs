#![forbid(unsafe_code)]
//! Cross-interface integration executable using two explicitly configured
//! synthetic PLMNs and real loopback control/data packets. No OS routing,
//! RF, external operator or production UE attachment.
use icell_gtpv2c::{self as g, Fteid, Ie, MessageType as G, Packet};
use icell_n16 as n16;
use icell_n9 as n9;
use icell_pfcp_session as pf;
use icell_roaming_policy::{Breakout, Direction, Plmn, Registry, Request, Service};
use icell_s8::Tunnel;
use serde::Deserialize;
use std::{
    collections::HashSet,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::{TcpListener, UdpSocket};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
macro_rules! step {
    ($e:expr) => {
        $e.map_err(|e| io::Error::other(format!("{e:?}")))?
    };
}
fn need(ok: bool, message: &str) -> Result<()> {
    if !ok {
        return Err(io::Error::other(message).into());
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct C {
    policy_file: PathBuf,
    home: Plmn,
    visited: Plmn,
    home_tenant: String,
    visited_tenant: String,
    home_realm: String,
    visited_realm: String,
    imsi: String,
    dnn: String,
    ue_ipv4: Ipv4Addr,
    s8_service_ipv4: Ipv4Addr,
    n9_service_ipv4: Ipv4Addr,
    s8c_visited: SocketAddrV4,
    s8c_home: SocketAddrV4,
    s8u_visited: SocketAddrV4,
    s8u_home: SocketAddrV4,
    n9_visited: SocketAddrV4,
    n9_home: SocketAddrV4,
    n16_home: SocketAddrV4,
    pfcp_cp_visited: SocketAddrV4,
    pfcp_up_visited: SocketAddrV4,
    pfcp_cp_home: SocketAddrV4,
    pfcp_up_home: SocketAddrV4,
}
impl C {
    fn request(&self, home: bool, service: Service) -> Request<'_> {
        Request {
            tenant: if home {
                &self.home_tenant
            } else {
                &self.visited_tenant
            },
            direction: if home {
                Direction::Outbound
            } else {
                Direction::Inbound
            },
            home: self.home.clone(),
            visited: self.visited.clone(),
            partner_realm: if home {
                &self.visited_realm
            } else {
                &self.home_realm
            },
            service,
        }
    }
    fn validate(&self, r: &Registry) -> Result<()> {
        let mut addrs = HashSet::new();
        for a in [
            self.s8c_visited,
            self.s8c_home,
            self.s8u_visited,
            self.s8u_home,
            self.n9_visited,
            self.n9_home,
            self.n16_home,
            self.pfcp_cp_visited,
            self.pfcp_cp_home,
            self.pfcp_up_visited,
            self.pfcp_up_home,
        ] {
            need(
                a.ip().is_loopback() && a.port() >= 1024 && addrs.insert(a),
                "invalid or overlapping loopback endpoints",
            )?;
        }
        need(
            self.ue_ipv4.is_private()
                && self.s8_service_ipv4.is_documentation()
                && self.n9_service_ipv4.is_private()
                && self.ue_ipv4 != self.n9_service_ipv4,
            "invalid synthetic packet addresses",
        )?;
        for h in [true, false] {
            for s in [Service::S8, Service::N9] {
                need(
                    step!(r.authorize(&self.request(h, s))).breakout == Breakout::HomeRouted,
                    "home routing agreement required",
                )?;
            }
        }
        Ok(())
    }
}
fn read(path: &Path) -> Result<String> {
    let mut s = String::new();
    std::fs::File::open(path)?
        .take(65537)
        .read_to_string(&mut s)?;
    need(s.len() <= 65536, "config too large")?;
    Ok(s)
}
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&24u16.to_be_bytes());
    b[8] = 64;
    b[9] = 253;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    let mut sum: u32 = b[..20]
        .chunks_exact(2)
        .map(|x| u32::from(u16::from_be_bytes([x[0], x[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b
}
fn f(kind: u8, teid: u32, ip: Ipv4Addr) -> Fteid {
    Fteid {
        interface_type: kind,
        teid,
        ipv4: ip.octets(),
    }
}
async fn ctrl(s: &UdpSocket, h: &UdpSocket, req: &Packet, resp: Packet) -> Result<Packet> {
    let sa = s.local_addr()?;
    let ha = h.local_addr()?;
    let teid = resp.teid;
    let server = g::transport::serve_once(h, sa, Duration::from_secs(4), |received| {
        if received != req {
            return Err(g::Error::Profile);
        }
        Ok((resp, teid))
    });
    let client = g::transport::exchange(s, ha, req, teid, Duration::from_secs(4));
    let (a, b) = tokio::join!(server, client);
    step!(a);
    Ok(step!(b))
}
async fn s8(c: &C, r: &Registry) -> Result<()> {
    let cp_v = UdpSocket::bind(c.s8c_visited).await?;
    let cp_h = UdpSocket::bind(c.s8c_home).await?;
    let visited = step!(icell_identity::Plmn::new(c.visited.mcc(), c.visited.mnc()));
    let (sc, pc, su, pu) = (0x1111, 0x3333, 0x2222, 0x4444);
    let req = Packet {
        message_type: G::CreateSessionRequest,
        teid: 0,
        sequence: 1,
        ies: vec![
            step!(Ie::imsi(&c.imsi)),
            step!(Ie::rat_eutran()),
            step!(Ie::serving_network(&visited)),
            step!(Ie::uli_tai_ecgi(&visited, 1, 2)),
            step!(Ie::fteid(0, f(6, sc, *c.s8c_visited.ip()))),
            step!(Ie::apn(&c.dnn)),
            step!(Ie::selection_mode(0)),
            step!(Ie::pdn_ipv4()),
            step!(Ie::paa_ipv4([0; 4])),
            step!(Ie::apn_restriction(0)),
            step!(Ie::ambr(1000, 2000)),
            step!(Ie::bearer(vec![
                step!(Ie::ebi(5)),
                step!(Ie::fteid(2, f(4, su, *c.s8u_visited.ip()))),
                step!(Ie::bearer_qos_non_gbr(9, 9))
            ])),
            step!(Ie::recovery(0)),
        ],
    };
    let resp = Packet {
        message_type: G::CreateSessionResponse,
        teid: sc,
        sequence: 1,
        ies: vec![
            step!(Ie::cause(16)),
            step!(Ie::fteid(1, f(7, pc, *c.s8c_home.ip()))),
            step!(Ie::paa_ipv4(c.ue_ipv4.octets())),
            step!(Ie::apn_restriction(0)),
            step!(Ie::bearer(vec![
                step!(Ie::ebi(5)),
                step!(Ie::cause(16)),
                step!(Ie::fteid(2, f(5, pu, *c.s8u_home.ip()))),
                step!(Ie::charging_id(1))
            ])),
        ],
    };
    let result = ctrl(&cp_v, &cp_h, &req, resp).await?;
    let mut t = step!(
        Tunnel::establish_from_exchange_at(
            r,
            &c.request(true, Service::S8),
            &req,
            &result,
            c.s8_service_ipv4,
            c.s8u_visited.port(),
            c.s8u_home.port()
        )
        .await
    );
    let up = ipv4(c.ue_ipv4, c.s8_service_ipv4);
    let down = ipv4(c.s8_service_ipv4, c.ue_ipv4);
    step!(t.uplink(&up).await);
    need(step!(t.receive_at_pgw().await) == up, "S8 uplink mismatch")?;
    let modify = Packet {
        message_type: G::ModifyBearerRequest,
        teid: pc,
        sequence: 2,
        ies: vec![
            step!(Ie::fteid(0, f(6, sc, *c.s8c_visited.ip()))),
            step!(Ie::bearer(vec![
                step!(Ie::ebi(5)),
                step!(Ie::fteid(1, f(4, 0x5555, *c.s8u_visited.ip())))
            ])),
        ],
    };
    let modified = Packet {
        message_type: G::ModifyBearerResponse,
        teid: sc,
        sequence: 2,
        ies: vec![
            step!(Ie::cause(16)),
            step!(Ie::bearer(vec![step!(Ie::ebi(5)), step!(Ie::cause(16))])),
        ],
    };
    let received = ctrl(&cp_v, &cp_h, &modify, modified).await?;
    step!(t.modify_from_exchange(&modify, &received));
    step!(t.downlink(&down).await);
    need(
        step!(t.receive_at_sgw().await) == down,
        "S8 downlink mismatch",
    )?;
    let del = Packet {
        message_type: G::DeleteSessionRequest,
        teid: pc,
        sequence: 3,
        ies: vec![step!(Ie::ebi(5))],
    };
    let deleted = Packet {
        message_type: G::DeleteSessionResponse,
        teid: sc,
        sequence: 3,
        ies: vec![step!(Ie::cause(16))],
    };
    let received = ctrl(&cp_v, &cp_h, &del, deleted).await?;
    step!(t.release_from_exchange(&del, &received));
    need(t.uplink(&up).await.is_err(), "S8 forwarded after release")?;
    println!(
        "S8: real GTPv2-C UDP Create/Modify/Delete, actual bidirectional GTP-U, release verified"
    );
    Ok(())
}
async fn pf_exchange(
    cp: &UdpSocket,
    up: &UdpSocket,
    table: &mut pf::SessionTable,
    req: &pf::SessionRequest,
) -> Result<pf::SessionResponse> {
    let ca = cp.local_addr()?;
    let ua = up.local_addr()?;
    let mut b = [0u8; 8192];
    cp.send_to(&step!(req.encode()), ua).await?;
    let (n, peer) = tokio::time::timeout(Duration::from_secs(4), up.recv_from(&mut b)).await??;
    need(peer == ca, "PFCP peer mismatch")?;
    let SocketAddr::V4(peer) = peer else {
        return Err(io::Error::other("PFCP IPv4 required").into());
    };
    let response = step!(table.handle(peer, &b[..n]));
    up.send_to(&response, peer).await?;
    let (n, peer) = tokio::time::timeout(Duration::from_secs(4), cp.recv_from(&mut b)).await??;
    need(peer == ua, "PFCP response peer mismatch")?;
    let parsed = step!(pf::SessionResponse::decode(&b[..n]));
    need(
        parsed.sequence == req.sequence,
        "PFCP response sequence mismatch",
    )?;
    Ok(parsed)
}
fn rules(
    c: &C,
    home: bool,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    local_teid: u32,
    remote_teid: u32,
    qfi: u8,
) -> pf::Rules {
    use pf::{Action, FTeid, Far, Interface as I, Pdi, Pdr, UeAddress as U};
    let (side, other, receive, send) = if home {
        (
            I::Access,
            I::Core,
            U::Source(c.ue_ipv4),
            U::Destination(c.ue_ipv4),
        )
    } else {
        (
            I::Core,
            I::Access,
            U::Destination(c.ue_ipv4),
            U::Source(c.ue_ipv4),
        )
    };
    pf::Rules {
        pdrs: vec![
            Pdr {
                id: 1,
                precedence: 100,
                pdi: Pdi {
                    source: side,
                    fteid: Some(FTeid {
                        teid: local_teid,
                        ipv4: local,
                    }),
                    ue: receive,
                    qfi: Some(qfi),
                },
                outer_removal: true,
                far_id: 1,
            },
            Pdr {
                id: 2,
                precedence: 100,
                pdi: Pdi {
                    source: other,
                    fteid: None,
                    ue: send,
                    qfi: Some(qfi),
                },
                outer_removal: false,
                far_id: 2,
            },
        ],
        fars: vec![
            Far {
                id: 1,
                action: Action::Forward {
                    destination: other,
                    outer: None,
                },
            },
            Far {
                id: 2,
                action: Action::Forward {
                    destination: side,
                    outer: Some(FTeid {
                        teid: remote_teid,
                        ipv4: remote,
                    }),
                },
            },
        ],
    }
}
async fn setup_pfcp(
    c: &C,
    home: bool,
    b: n16::Binding,
) -> Result<(UdpSocket, UdpSocket, pf::SessionTable, u64)> {
    let (cp_addr, up_addr, local, remote, local_teid, remote_teid) = if home {
        (
            c.pfcp_cp_home,
            c.pfcp_up_home,
            *b.home.ip(),
            *b.visited.ip(),
            b.uplink_teid,
            b.downlink_teid,
        )
    } else {
        (
            c.pfcp_cp_visited,
            c.pfcp_up_visited,
            *b.visited.ip(),
            *b.home.ip(),
            b.downlink_teid,
            b.uplink_teid,
        )
    };
    let cp = UdpSocket::bind(cp_addr).await?;
    let up = UdpSocket::bind(up_addr).await?;
    let mut table = step!(pf::SessionTable::new(
        *up_addr.ip(),
        pf::PeerPolicy {
            cp_peer: cp_addr,
            allowed_ue: vec![c.ue_ipv4],
            local_tunnels: vec![local],
            remote_tunnels: vec![remote]
        },
        4,
        32
    ));
    let expected = rules(c, home, local, remote, local_teid, remote_teid, b.qfi);
    let req = pf::SessionRequest {
        sequence: 1,
        body: pf::RequestBody::Establish {
            node: *cp_addr.ip(),
            cp: pf::FSeid {
                seid: b.session_id,
                ipv4: *cp_addr.ip(),
            },
            rules: expected.clone(),
        },
    };
    let response = pf_exchange(&cp, &up, &mut table, &req).await?;
    let seid = match response.body {
        pf::ResponseBody::Established {
            cause: pf::Cause::Accepted,
            up: Some(x),
            ..
        } => x.seid,
        _ => return Err(io::Error::other("PFCP establishment denied").into()),
    };
    need(
        table.session(seid).is_some_and(|s| s.rules == expected),
        "PFCP accepted rules mismatch",
    )?;
    Ok((cp, up, table, seid))
}
async fn n9_path(c: &C, r: &Registry) -> Result<()> {
    let mut visited = step!(n9::Endpoint::bind(n9::Role::Visited, c.n9_visited));
    let mut home = step!(n9::Endpoint::bind(n9::Role::Home, c.n9_home));
    let b = n16::Binding {
        session_id: 77,
        ue_ipv4: c.ue_ipv4,
        data_peer_ipv4: c.n9_service_ipv4,
        visited: visited.local_addr(),
        home: home.local_addr(),
        uplink_teid: 0x10203040,
        downlink_teid: 0x50607080,
        qfi: 9,
    };
    let profile = n16::Provision {
        tenant: c.home_tenant.clone(),
        home_plmn: c.home.clone(),
        visited_plmn: c.visited.clone(),
        realm: c.visited_realm.clone(),
        supi: format!("imsi-{}", c.imsi),
        pdu_session_id: 1,
        dnn: c.dnn.clone(),
        snssai: n16::Snssai {
            sst: 1,
            sd: "010203".into(),
        },
        vsmf_id: "12345678-1234-1234-1234-123456789abc".into(),
        hsmf_id: "12345678-1234-1234-1234-123456789def".into(),
        callback_uri: "http://127.0.0.1:8081/nsmf-pdusession/v1/pdu-sessions/visited-77".into(),
        ambr: n16::Ambr {
            uplink: "100 Mbps".into(),
            downlink: "100 Mbps".into(),
        },
        qos_rules: vec![1, 0, 6, 0x31, 0x30, 1, 1, 255, 9],
        binding: b,
    };
    let create = profile.create_data();
    let modify = profile.modify_data();
    let state = Arc::new(Mutex::new(step!(n16::HomeSmf::new(r, profile))));
    let listener = TcpListener::bind(c.n16_home).await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(n16::serve(listener, state.clone()));
    let mut client =
        step!(n16::VisitingClient::connect(addr, r, &c.request(false, Service::N9)).await);
    let (status, _, body) = step!(
        client
            .post(n16::COLLECTION, serde_json::to_vec(&create)?)
            .await
    );
    need(status.as_u16() == 201, "N16 create rejected")?;
    let accepted: n16::CreatedData = serde_json::from_slice(&body)?;
    need(
        accepted.hcn_tunnel_info.gtp_teid == format!("{:08x}", b.uplink_teid)
            && accepted.hcn_tunnel_info.ipv4_addr == *b.home.ip()
            && accepted.ue_ipv4_address == b.ue_ipv4,
        "N16 tunnel mismatch",
    )?;
    let up = ipv4(b.ue_ipv4, b.data_peer_ipv4);
    let down = ipv4(b.data_peer_ipv4, b.ue_ipv4);
    need(
        visited.send(b.session_id, &up).is_err(),
        "forward before UPF setup",
    )?;
    let (vc, vu, mut vt, vs) = setup_pfcp(c, false, b).await?;
    let (hc, hu, mut ht, hs) = setup_pfcp(c, true, b).await?;
    // Convert only the explicitly checked installed PFCP rules and exact N16
    // binding to the transport's session specification.
    let spec = n9::SessionSpec {
        session_id: b.session_id,
        ue_ipv4: b.ue_ipv4,
        data_peer_ipv4: b.data_peer_ipv4,
        visited: b.visited,
        home: b.home,
        uplink_teid: b.uplink_teid,
        downlink_teid: b.downlink_teid,
        qfi: b.qfi,
    };
    step!(visited.provision(r, &c.request(false, Service::N9), spec));
    step!(home.provision(r, &c.request(true, Service::N9), spec));
    step!(state.lock().unwrap().confirm_upfs(b));
    let reference = step!(
        client
            .post(
                &format!("{}/lab-{}/modify", n16::COLLECTION, b.session_id),
                serde_json::to_vec(&modify)?
            )
            .await
    );
    need(
        reference.0.as_u16() == 204 && state.lock().unwrap().active_binding() == Some(b),
        "N16 modify failed",
    )?;
    step!(visited.send(b.session_id, &up));
    need(step!(home.recv()).payload == up, "N9 uplink mismatch")?;
    step!(home.send(b.session_id, &down));
    need(
        step!(visited.recv()).payload == down,
        "N9 downlink mismatch",
    )?;
    let release = step!(
        client
            .post(
                &format!("{}/lab-{}/release", n16::COLLECTION, b.session_id),
                vec![]
            )
            .await
    );
    need(
        release.0.as_u16() == 204 && state.lock().unwrap().active_binding().is_none(),
        "N16 release failed",
    )?;
    for (cp, up, t, seid) in [(vc, vu, &mut vt, vs), (hc, hu, &mut ht, hs)] {
        let resp = pf_exchange(
            &cp,
            &up,
            t,
            &pf::SessionRequest {
                sequence: 2,
                body: pf::RequestBody::Delete { up_seid: seid },
            },
        )
        .await?;
        need(
            matches!(
                resp.body,
                pf::ResponseBody::Deleted {
                    cause: pf::Cause::Accepted,
                    ..
                }
            ) && t.is_empty(),
            "PFCP release failed",
        )?;
    }
    step!(home.remove(b.session_id));
    step!(visited.remove(b.session_id));
    need(
        visited.send(b.session_id, &up).is_err(),
        "N9 forwarded after release",
    )?;
    server.abort();
    println!("N9: actual N16 HTTP/2 Create/Modify/Release, two real PFCP UDP sessions, matching rule bindings, bidirectional N9 UDP and teardown verified");
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = match args.next() {
        Some(arg) if arg == "--config" => PathBuf::from(
            args.next()
                .ok_or_else(|| io::Error::other("missing configuration path"))?,
        ),
        _ => return Err(io::Error::other("usage: icell-roaming-data --config path.json").into()),
    };
    need(args.next().is_none(), "unexpected argument")?;
    let c: C = serde_json::from_str(&read(&path)?)?;
    let r = step!(Registry::from_json(&read(
        &path.parent().unwrap_or(Path::new(".")).join(&c.policy_file)
    )?));
    c.validate(&r)?;
    println!(
        "Home {}-{} / visited {}-{}; configured isolated interconnect test",
        c.home.mcc(),
        c.home.mnc(),
        c.visited.mcc(),
        c.visited.mnc()
    );
    s8(&c, &r).await?;
    n9_path(&c, &r).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn configured_two_plmn_control_and_data_paths() {
        let mut c: C =
            serde_json::from_str(include_str!("../../../config/home-routed.json")).unwrap();
        let r = Registry::from_json(include_str!("../../../config/home-routed-agreements.json"))
            .unwrap();
        // Bind all sockets to ephemeral ports until allocated, then hand them
        // back to the isolated integration routines. TCP and UDP allocations
        // are kept distinct and duplicate addresses are rejected by Config.
        let mut held = Vec::new();
        for field in [
            &mut c.s8c_visited,
            &mut c.s8c_home,
            &mut c.s8u_visited,
            &mut c.s8u_home,
            &mut c.n9_visited,
            &mut c.n9_home,
            &mut c.pfcp_cp_visited,
            &mut c.pfcp_up_visited,
            &mut c.pfcp_cp_home,
            &mut c.pfcp_up_home,
        ] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let SocketAddr::V4(addr) = socket.local_addr().unwrap() else {
                panic!("IPv4 required")
            };
            *field = addr;
            held.push(socket);
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            panic!("IPv4 required")
        };
        c.n16_home = addr;
        // Extremely unlikely if the separate TCP ephemeral allocator reused a
        // UDP address; replace it until config is distinct.
        if held
            .iter()
            .any(|s| s.local_addr().unwrap() == SocketAddr::V4(addr))
        {
            drop(listener);
            let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let SocketAddr::V4(a2) = listener2.local_addr().unwrap() else {
                panic!("IPv4 required")
            };
            c.n16_home = a2;
            drop(listener2);
        } else {
            drop(listener);
        }
        drop(held);
        c.validate(&r).unwrap();
        s8(&c, &r).await.unwrap();
        n9_path(&c, &r).await.unwrap();
    }
}
