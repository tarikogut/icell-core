use icell_smsf::*;
// Hand-built TS24.501 SMS payload container 2, TS24.011 CP-DATA,
// RP-DATA MO (empty originator, synthetic SMSC 00101), and TS23.040
// SMS-SUBMIT (UCS2 "OK", destination 00102).
const RP: &[u8] = &[
    0, 0x42, 0, 4, 0x81, 0, 1, 0xf1, 14, 1, 0x55, 5, 0x81, 0, 1, 0xf2, 0, 8, 4, 0, 0x4f, 0, 0x4b,
];
const UL: &[u8] = &[
    0x7e, 0, 0x67, 2, 0, 26, 0x19, 1, 23, 0, 0x42, 0, 4, 0x81, 0, 1, 0xf1, 14, 1, 0x55, 5, 0x81, 0,
    1, 0xf2, 0, 8, 4, 0, 0x4f, 0, 0x4b,
];
#[test]
fn independent_wire_and_negatives() {
    let cp = Cp::decode(Direction::Uplink, UL).unwrap();
    assert!(
        cp == Cp::Data {
            ti: 1,
            rp: RP.to_vec()
        }
    );
    assert_eq!(cp.encode(Direction::Uplink).unwrap(), UL);
    for n in 0..UL.len() {
        assert!(Cp::decode(Direction::Uplink, &UL[..n]).is_err())
    }
    let s = Submit::decode_rp(RP).unwrap();
    assert_eq!(s.rp_ref, 0x42);
    assert_eq!(s.tp_ref, 0x55);
    assert_eq!(s.smsc, "00101");
    assert_eq!(s.destination, "00102");
    assert_eq!(s.ucs2, [0, 0x4f, 0, 0x4b]);
    let mut bad = RP.to_vec();
    bad[2] = 1;
    assert!(Submit::decode_rp(&bad).is_err());
    let mut bad = UL.to_vec();
    bad[3] = 1;
    assert!(Cp::decode(Direction::Uplink, &bad).is_err());
    let mut bad = RP.to_vec();
    bad[9] = 0x41;
    assert!(Submit::decode_rp(&bad).is_err());
    assert_eq!(
        Cp::Ack { ti: 1 }.encode(Direction::Downlink).unwrap(),
        [0x7e, 0, 0x68, 2, 0, 2, 0x99, 4]
    );
    assert_eq!(
        Cp::Data {
            ti: 1,
            rp: vec![3, 0x42]
        }
        .encode(Direction::Downlink)
        .unwrap(),
        [0x7e, 0, 0x68, 2, 0, 5, 0x99, 1, 2, 3, 0x42]
    );
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires dedicated ephemeral PostgreSQL"]
async fn protected_nas_durable_sms() {
    use icell_nas_security::{Access, NasSecurity, Role, derive_nas_keys};
    use icell_smsc::{Outcome, Repository, State};
    async fn repository() -> Repository {
        let c: tokio_postgres::Config = std::env::var("ICELL_SMSF_TEST_PG_URL")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(c.get_dbname(), Some("icell_smsf_test"));
        assert!(c.get_hostaddrs().is_empty() && !c.get_hosts().is_empty());
        assert!(c.get_hosts().iter().all(|h|matches!(h,tokio_postgres::config::Host::Unix(p) if p.starts_with("/tmp")||p.starts_with("/private/tmp"))));
        let (client, conn) = c.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Repository::new(client)
    }
    fn scope() -> Scope {
        Scope::new(
            "fixture".into(),
            "registration-1".into(),
            "00103".into(),
            "00101".into(),
            "00102".into(),
        )
        .unwrap()
    }
    let mut db = repository().await;
    db.migrate().await.unwrap();
    let mut amf = NasSecurity::new(
        derive_nas_keys(&[0xaa; 32], 2, 2).unwrap(),
        Access::ThreeGpp,
        Role::Amf,
    );
    let mut ue = NasSecurity::new(
        derive_nas_keys(&[0xaa; 32], 2, 2).unwrap(),
        Access::ThreeGpp,
        Role::Ue,
    );
    let mut sms = Smsf::new(scope());
    let protected = ue.protect(UL).unwrap();
    let a = sms
        .receive(&mut amf, &mut db, "procedure-1", &protected)
        .await
        .unwrap();
    assert!(!a.complete);
    assert_eq!(a.protected.len(), 2);
    assert!(
        Cp::decode(Direction::Downlink, &ue.unprotect(&a.protected[0]).unwrap()).unwrap()
            == Cp::Ack { ti: 1 }
    );
    assert!(
        Cp::decode(Direction::Downlink, &ue.unprotect(&a.protected[1]).unwrap()).unwrap()
            == Cp::Data {
                ti: 1,
                rp: vec![3, 0x42]
            }
    );
    assert!(matches!(
        sms.receive(&mut amf, &mut db, "procedure-1", &protected)
            .await,
        Err(Error::Security)
    ));
    // Fresh NAS COUNT but exact application retransmit, same queue ID.
    let second = sms
        .receive(&mut amf, &mut db, "procedure-1", &ue.protect(UL).unwrap())
        .await
        .unwrap();
    assert_eq!(a.queue_id, second.queue_id);
    for q in &second.protected {
        ue.unprotect(q).unwrap();
    }
    let ack = ue
        .protect(&Cp::Ack { ti: 1 }.encode(Direction::Uplink).unwrap())
        .unwrap();
    let complete = sms
        .receive(&mut amf, &mut db, "procedure-1", &ack)
        .await
        .unwrap();
    assert!(complete.complete);
    assert_eq!(complete.queue_id, a.queue_id);
    drop(sms);
    drop(db);
    let mut db = repository().await;
    let mut sms = Smsf::new(scope());
    let replay = sms
        .receive(&mut amf, &mut db, "procedure-1", &ue.protect(UL).unwrap())
        .await
        .unwrap();
    assert_eq!(replay.queue_id, a.queue_id);
    let mut altered = UL.to_vec();
    *altered.last_mut().unwrap() = b'X';
    assert!(matches!(
        sms.receive(
            &mut amf,
            &mut db,
            "procedure-1",
            &ue.protect(&altered).unwrap()
        )
        .await,
        Err(Error::Conflict)
    ));
    let mut next = Smsf::new(scope());
    assert!(matches!(
        next.receive(
            &mut amf,
            &mut db,
            "procedure-1",
            &ue.protect(&altered).unwrap()
        )
        .await,
        Err(Error::Conflict)
    ));
    let mut changed_rp = UL.to_vec();
    changed_rp[10] = 0x43; // same content, different RP reference, after reconnect
    assert!(matches!(
        next.receive(
            &mut amf,
            &mut db,
            "procedure-1",
            &ue.protect(&changed_rp).unwrap()
        )
        .await,
        Err(Error::Conflict)
    ));
    let lease = db.lease(20).await.unwrap().unwrap();
    assert_eq!(lease.id, a.queue_id);
    assert_eq!(lease.message.source, "00103");
    assert_eq!(lease.message.destination, "00102");
    assert_eq!(lease.message.payload, [0, 0x4f, 0, 0x4b]);
    assert!(db.lease(20).await.unwrap().is_none());
    assert_eq!(
        db.finish(lease.id, &lease.token, Outcome::Delivered, 0)
            .await
            .unwrap(),
        State::Delivered
    );
    assert_eq!(
        db.receipt(lease.id).await.unwrap().unwrap().state,
        State::Delivered
    );
}
