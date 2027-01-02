#![forbid(unsafe_code)]
//! TS 29.244 restricted PFCP IPv4 session codec and preauthorized loopback state.
//! No live carrier connectivity, association negotiation, or packet forwarding.
mod codec;
mod state;
pub use codec::*;
pub use state::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::time::Duration;
    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }
    fn local() -> Ipv4Addr {
        ip(127, 0, 0, 2)
    }
    fn remote() -> Ipv4Addr {
        ip(127, 0, 0, 3)
    }
    fn cp() -> Ipv4Addr {
        Ipv4Addr::LOCALHOST
    }
    fn ue() -> Ipv4Addr {
        ip(10, 1, 0, 10)
    }
    fn rules() -> Rules {
        Rules {
            pdrs: vec![Pdr {
                id: 1,
                precedence: 100,
                pdi: Pdi {
                    source: Interface::Access,
                    fteid: Some(FTeid {
                        teid: 10,
                        ipv4: local(),
                    }),
                    ue: UeAddress::Source(ue()),
                    qfi: Some(9),
                },
                outer_removal: true,
                far_id: 1,
            }],
            fars: vec![Far {
                id: 1,
                action: Action::Forward {
                    destination: Interface::Core,
                    outer: Some(FTeid {
                        teid: 20,
                        ipv4: remote(),
                    }),
                },
            }],
        }
    }
    fn establish(seq: u32) -> SessionRequest {
        SessionRequest {
            sequence: seq,
            body: RequestBody::Establish {
                node: cp(),
                cp: FSeid {
                    seid: 100,
                    ipv4: cp(),
                },
                rules: rules(),
            },
        }
    }
    fn modify(seq: u32, up_seid: u64, changes: Vec<Change>) -> SessionRequest {
        SessionRequest {
            sequence: seq,
            body: RequestBody::Modify { up_seid, changes },
        }
    }
    fn delete(seq: u32, up_seid: u64) -> SessionRequest {
        SessionRequest {
            sequence: seq,
            body: RequestBody::Delete { up_seid },
        }
    }
    fn policy(peer: SocketAddrV4) -> PeerPolicy {
        PeerPolicy {
            cp_peer: peer,
            allowed_ue: vec![ue(), ip(10, 1, 0, 11)],
            local_tunnels: vec![local()],
            remote_tunnels: vec![remote()],
        }
    }
    fn response(
        table: &mut SessionTable,
        peer: SocketAddrV4,
        r: &SessionRequest,
    ) -> SessionResponse {
        SessionResponse::decode(&table.handle(peer, &r.encode().unwrap()).unwrap()).unwrap()
    }
    #[test]
    fn establishment_wire_fixture() {
        let packet = establish(0x010203).encode().unwrap();
        // Independently constructed expected IE wire bytes, TS 29.244 §§7.5,8.2.
        // Header length excludes first 4 octets. CP header SEID=0.
        let expected = &[
            0x21, 50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 0, 0, 60, 0, 5, 0, 127, 0, 0, 1, 0,
            57, 0, 13, 2, 0, 0, 0, 0, 0, 0, 0, 100, 127, 0, 0, 1, 0, 1, 0, 63, 0, 56, 0, 2, 0, 1,
            0, 29, 0, 4, 0, 0, 0, 100, 0, 2, 0, 32, 0, 20, 0, 1, 0, 0, 21, 0, 9, 1, 0, 0, 0, 10,
            127, 0, 0, 2, 0, 93, 0, 5, 2, 10, 1, 0, 10, 0, 124, 0, 1, 9, 0, 95, 0, 1, 0, 0, 108, 0,
            4, 0, 0, 0, 1,
            // FAR bytes appended separately below.
        ];
        // Use explicit vector assembly below (full packet including FAR) to guard lengths.
        let mut fixture = expected.to_vec();
        fixture.extend_from_slice(&[
            0, 3, 0, 36, 0, 108, 0, 4, 0, 0, 0, 1, 0, 44, 0, 1, 2, 0, 4, 0, 19, 0, 42, 0, 1, 1, 0,
            84, 0, 10, 1, 0, 0, 0, 0, 20, 127, 0, 0, 3,
        ]);
        // Explicit TLV fixture lengths are calculated from specification fields.
        let wire_len = (fixture.len() - 4) as u16;
        fixture[2..4].copy_from_slice(&wire_len.to_be_bytes());
        assert_eq!(packet, fixture);
        assert_eq!(
            SessionRequest::decode(&packet).unwrap(),
            establish(0x010203)
        );
    }
    #[test]
    fn strict_ie_rejection() {
        let p = establish(1).encode().unwrap();
        for i in 0..p.len() {
            assert!(SessionRequest::decode(&p[..i]).is_err());
        }
        let mut bad = p.clone();
        bad[0] = 0x23;
        assert!(SessionRequest::decode(&bad).is_err());
        bad = p.clone();
        bad[17] = 61;
        assert!(SessionRequest::decode(&bad).is_err());
        bad = p.clone();
        bad[19] = 0xff;
        assert!(SessionRequest::decode(&bad).is_err());
        let mut r = rules();
        r.pdrs[0].pdi.qfi = Some(64);
        assert!(r.validate().is_err());
    }
    #[test]
    fn transactional_state_and_replay() {
        let peer = SocketAddrV4::new(cp(), 32123);
        let mut t = SessionTable::new(local(), policy(peer), 4, 16).unwrap();
        let packet = establish(1).encode().unwrap();
        assert_eq!(
            t.handle(SocketAddrV4::new(cp(), 32124), &packet),
            Err(Error::Unauthorized)
        );
        assert!(t.is_empty());
        let first = t.handle(peer, &packet).unwrap();
        assert_eq!(t.handle(peer, &packet).unwrap(), first);
        assert_eq!(t.len(), 1);
        let accepted = SessionResponse::decode(&first).unwrap();
        let up = match accepted.body {
            ResponseBody::Established {
                cp_seid: 100,
                cause: Cause::Accepted,
                up: Some(v),
                ..
            } => v.seid,
            _ => panic!("unexpected response"),
        };
        let initial = t.session(up).unwrap().rules.clone();
        assert_eq!(
            t.handle(peer, &delete(1, up).encode().unwrap()),
            Err(Error::ReplayConflict)
        );
        let invalid = modify(
            2,
            up,
            vec![
                Change::UpdatePdr(PdrUpdate {
                    id: 1,
                    precedence: Some(55),
                    pdi: None,
                    add_outer_removal: false,
                    far_id: None,
                }),
                Change::RemoveFar(1),
            ],
        );
        assert!(matches!(
            response(&mut t, peer, &invalid).body,
            ResponseBody::Modified {
                cause: Cause::Rejected,
                ..
            }
        ));
        assert_eq!(t.session(up).unwrap().rules, initial);
        let changed = modify(
            3,
            up,
            vec![
                Change::UpdatePdr(PdrUpdate {
                    id: 1,
                    precedence: Some(55),
                    pdi: None,
                    add_outer_removal: false,
                    far_id: None,
                }),
                Change::UpdateFar(Far {
                    id: 1,
                    action: Action::Forward {
                        destination: Interface::Core,
                        outer: Some(FTeid {
                            teid: 21,
                            ipv4: remote(),
                        }),
                    },
                }),
            ],
        );
        let wire = changed.encode().unwrap();
        assert_eq!(SessionRequest::decode(&wire).unwrap(), changed);
        assert!(matches!(
            response(&mut t, peer, &changed).body,
            ResponseBody::Modified {
                cause: Cause::Accepted,
                ..
            }
        ));
        assert_eq!(t.session(up).unwrap().rules.pdrs[0].precedence, 55);
        let removal = delete(4, up);
        let p = removal.encode().unwrap();
        let a = t.handle(peer, &p).unwrap();
        assert!(matches!(
            SessionResponse::decode(&a).unwrap().body,
            ResponseBody::Deleted {
                cause: Cause::Accepted,
                ..
            }
        ));
        assert_eq!(t.handle(peer, &p).unwrap(), a);
        assert!(t.is_empty());
        assert_eq!(
            t.handle(peer, &delete(5, up).encode().unwrap()),
            Err(Error::UnknownSession)
        );
    }
    #[test]
    fn forbidden_endpoints_and_collisions() {
        let peer = SocketAddrV4::new(cp(), 32123);
        let mut t = SessionTable::new(local(), policy(peer), 3, 16).unwrap();
        let mut e = establish(1);
        if let RequestBody::Establish { rules, .. } = &mut e.body {
            rules.fars[0].action = Action::Forward {
                destination: Interface::Core,
                outer: Some(FTeid {
                    teid: 9,
                    ipv4: ip(192, 0, 2, 1),
                }),
            };
        }
        assert!(matches!(
            response(&mut t, peer, &e).body,
            ResponseBody::Established {
                cause: Cause::Rejected,
                ..
            }
        ));
        assert!(t.is_empty());
        response(&mut t, peer, &establish(2));
        let mut e = establish(3);
        if let RequestBody::Establish { cp, .. } = &mut e.body {
            cp.seid = 101;
        }
        assert!(matches!(
            response(&mut t, peer, &e).body,
            ResponseBody::Established {
                cause: Cause::Rejected,
                ..
            }
        ));
        assert_eq!(t.len(), 1);
    }
    #[test]
    fn capacity_no_eviction() {
        let peer = SocketAddrV4::new(cp(), 32123);
        let mut t = SessionTable::new(local(), policy(peer), 2, 1).unwrap();
        let p = establish(1).encode().unwrap();
        let a = t.handle(peer, &p).unwrap();
        assert_eq!(t.handle(peer, &p).unwrap(), a);
        assert_eq!(
            t.handle(peer, &delete(2, 1).encode().unwrap()),
            Err(Error::Capacity)
        );
        assert_eq!(t.len(), 1);
    }
    #[test]
    fn actual_udp_loopback_lifecycle() {
        let cp_socket = UdpSocket::bind((cp(), 0)).unwrap();
        let up_socket = UdpSocket::bind((cp(), 0)).unwrap();
        cp_socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        up_socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let peer = match cp_socket.local_addr().unwrap() {
            SocketAddr::V4(v) => v,
            _ => panic!(),
        };
        let mut t = SessionTable::new(cp(), policy(peer), 2, 8).unwrap();
        let up_addr = up_socket.local_addr().unwrap();
        let mut buf = [0; MAX_SESSION_PACKET];
        for (r, expected) in [
            (establish(1), 51),
            (
                modify(
                    2,
                    1,
                    vec![Change::UpdateFar(Far {
                        id: 1,
                        action: Action::Drop,
                    })],
                ),
                53,
            ),
            (delete(3, 1), 55),
        ] {
            cp_socket.send_to(&r.encode().unwrap(), up_addr).unwrap();
            let (n, from) = up_socket.recv_from(&mut buf).unwrap();
            let origin = match from {
                SocketAddr::V4(v) => v,
                _ => panic!(),
            };
            let reply = t.handle(origin, &buf[..n]).unwrap();
            up_socket.send_to(&reply, from).unwrap();
            let (n, from) = cp_socket.recv_from(&mut buf).unwrap();
            assert_eq!(from, up_addr);
            assert_eq!(buf[1], expected);
            assert_eq!(
                SessionResponse::decode(&buf[..n]).unwrap().sequence,
                r.sequence
            );
        }
        assert!(t.is_empty());
    }

    #[test]
    fn session_ue_is_immutable_and_egress_tunnel_unique() {
        let peer = SocketAddrV4::new(cp(), 32123);
        let mut table = SessionTable::new(local(), policy(peer), 3, 12).unwrap();
        response(&mut table, peer, &establish(1));
        let mut p = rules().pdrs[0].pdi.clone();
        p.ue = UeAddress::Source(ip(10, 1, 0, 11));
        let change = modify(
            2,
            1,
            vec![Change::UpdatePdr(PdrUpdate {
                id: 1,
                precedence: None,
                pdi: Some(p),
                add_outer_removal: false,
                far_id: None,
            })],
        );
        assert!(matches!(
            response(&mut table, peer, &change).body,
            ResponseBody::Modified {
                cause: Cause::Rejected,
                ..
            }
        ));
        assert_eq!(table.session(1).unwrap().rules.pdrs[0].pdi.ue.ipv4(), ue());
        let mut other = establish(3);
        if let RequestBody::Establish { cp, rules, .. } = &mut other.body {
            cp.seid = 101;
            rules.pdrs[0].pdi.ue = UeAddress::Source(ip(10, 1, 0, 11));
            rules.pdrs[0].pdi.fteid = Some(FTeid {
                teid: 11,
                ipv4: local(),
            });
        }
        assert!(matches!(
            response(&mut table, peer, &other).body,
            ResponseBody::Established {
                cause: Cause::Rejected,
                ..
            }
        ));
        assert_eq!(table.len(), 1);
    }
    #[test]
    fn sixteen_sessions_fit_exact_sixty_four_non_evicting_history() {
        let peer = SocketAddrV4::new(cp(), 32123);
        let mut allow = policy(peer);
        allow.allowed_ue = (2..=17).map(|last| ip(10, 45, 0, last)).collect();
        let mut table = SessionTable::new(local(), allow, 16, 64).unwrap();
        let mut receipts = Vec::new();
        let mut ids = Vec::new();
        for i in 0..16u32 {
            let mut req = establish(i + 1);
            if let RequestBody::Establish { cp, rules, .. } = &mut req.body {
                cp.seid = 100 + u64::from(i);
                rules.pdrs[0].pdi.ue = UeAddress::Source(ip(10, 45, 0, i as u8 + 2));
                rules.pdrs[0].pdi.fteid = Some(FTeid {
                    teid: 100 + i,
                    ipv4: local(),
                });
                rules.fars[0].action = Action::Drop;
            }
            let wire = req.encode().unwrap();
            let ack = table.handle(peer, &wire).unwrap();
            let ResponseBody::Established {
                cause: Cause::Accepted,
                up: Some(up),
                ..
            } = SessionResponse::decode(&ack).unwrap().body
            else {
                panic!("establish denied")
            };
            ids.push(up.seid);
            receipts.push((wire, ack));
        }
        assert_eq!(table.len(), 16);
        for (i, &id) in ids.iter().enumerate() {
            let req = modify(
                17 + i as u32,
                id,
                vec![Change::UpdateFar(Far {
                    id: 1,
                    action: Action::Forward {
                        destination: Interface::Core,
                        outer: Some(FTeid {
                            teid: 200 + i as u32,
                            ipv4: remote(),
                        }),
                    },
                })],
            );
            let wire = req.encode().unwrap();
            let ack = table.handle(peer, &wire).unwrap();
            assert!(matches!(
                SessionResponse::decode(&ack).unwrap().body,
                ResponseBody::Modified {
                    cause: Cause::Accepted,
                    ..
                }
            ));
            receipts.push((wire, ack));
        }
        for (i, &id) in ids.iter().enumerate() {
            let wire = delete(33 + i as u32, id).encode().unwrap();
            let ack = table.handle(peer, &wire).unwrap();
            assert!(matches!(
                SessionResponse::decode(&ack).unwrap().body,
                ResponseBody::Deleted {
                    cause: Cause::Accepted,
                    ..
                }
            ));
            receipts.push((wire, ack));
        }
        assert!(table.is_empty());
        for (wire, ack) in &receipts {
            assert_eq!(&table.handle(peer, wire).unwrap(), ack);
        }
        assert!(table.is_empty());
        assert_eq!(
            table.handle(peer, &delete(1, ids[0]).encode().unwrap()),
            Err(Error::ReplayConflict)
        );
        // The extra 16 entries are used only by denied out-of-scope requests;
        // none can evict the prior accepted receipts or resurrect a session.
        for seq in 49..=64 {
            let req = establish(seq);
            assert!(matches!(
                response(&mut table, peer, &req).body,
                ResponseBody::Established {
                    cause: Cause::Rejected,
                    ..
                }
            ));
        }
        assert_eq!(
            table.handle(peer, &establish(65).encode().unwrap()),
            Err(Error::Capacity)
        );
        assert_eq!(&table.handle(peer, &receipts[0].0).unwrap(), &receipts[0].1);
        assert!(table.is_empty());
    }
}
