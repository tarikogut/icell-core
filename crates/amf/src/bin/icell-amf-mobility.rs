#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("SCTP mobility fixture requires Linux");
}
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use icell_amf::{Amf, Status};
    use icell_ue_mobility::{Action, Registry, Stmsi, Tai};
    use ran_codec::{mobility as ng, nas};
    use ran_transport::{
        RanProtocol,
        linux::{Config, Listener},
    };
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;
    if std::env::var("ICELL_INTEGRATION_TEST").as_deref() != Ok("1") {
        return Err("synthetic test only".into());
    }
    fn key(name: &str) -> Result<Zeroizing<[u8; 16]>, Box<dyn std::error::Error>> {
        let s = Zeroizing::new(std::env::var(name)?);
        if s.len() != 32 || !s.is_ascii() {
            return Err("bad synthetic key".into());
        }
        let mut a = Zeroizing::new([0; 16]);
        for (i, b) in a.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
        }
        Ok(a)
    }
    let cfg = icell_config::Config::from_cli()?;
    let mut amf = Amf::new(
        &cfg,
        *key("ICELL_TEST_K")?,
        *key("ICELL_TEST_OPC")?,
        std::env::var("ICELL_TEST_SQN")?.parse()?,
    )?;
    if amf.n3_addresses().is_some() {
        return Err("registration-only mobility fixture requires no N3".into());
    }
    let listener = Listener::bind(
        cfg.listen.amf_ngap,
        Config {
            timeout: Duration::from_secs(20),
            ..Config::new(RanProtocol::Ngap)
        },
    )?;
    println!("Mobility AMF ready");
    let mut conn = listener.accept()?;
    let mut access = amf.association();
    for _ in 0..16 {
        let r = conn.recv()?;
        let result = access.handle(r.stream, &r.payload)?;
        if !result.payload.is_empty() {
            conn.send(result.stream, &result.payload)?;
        }
        if result.status == Status::Registered {
            break;
        }
    }
    let ctx = access.take_registered_mobility()?;
    println!("Verified protected Registration Complete before mobility");
    let tai =
        Tai::new(&cfg.network.plmn()?, cfg.network.tac_bytes()).map_err(|e| format!("{e:?}"))?;
    let mut registry = Registry::new(1).map_err(|e| format!("{e:?}"))?;
    let assoc = registry
        .trusted_association(vec![tai])
        .map_err(|e| format!("{e:?}"))?;
    let stmsi = Stmsi::from_guti(&ctx.guti).encode();
    let b = registry
        .add_authenticated(
            assoc,
            ctx.ran_ue_id,
            ctx.stream,
            ctx.supi,
            ctx.guti,
            0,
            tai,
            vec![tai],
            ctx.security,
            vec![],
        )
        .map_err(|e| format!("{e:?}"))?;
    if b.amf_ue_id != ctx.amf_ue_id {
        return Err("AMF ID correlation".into());
    }
    let Action::SuspendUserPlane {
        transaction: tx,
        sessions,
        ..
    } = registry
        .begin_release(b, Instant::now())
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("missing suspend".into());
    };
    if !sessions.is_empty() {
        return Err("unexpected data sessions".into());
    }
    registry
        .suspended(b, tx, Instant::now())
        .map_err(|e| format!("{e:?}"))?;
    conn.send(
        b.stream,
        &ng::encode_release_command(ng::ReleaseMessage {
            ids: ng::Ids {
                amf: b.amf_ue_id,
                ran: b.ran_ue_id,
            },
            cause: ng::ReleaseCause::UserInactivity,
        })
        .map_err(|e| format!("{e:?}"))?,
    )?;
    let r = conn.recv()?;
    let ids =
        ng::decode_release_complete(&r.payload).map_err(|e| format!("release complete: {e:?}"))?;
    if r.stream != b.stream || ids.amf != b.amf_ue_id || ids.ran != b.ran_ue_id {
        return Err("release complete correlation".into());
    }
    registry
        .release_complete(b, tx, Instant::now())
        .map_err(|e| format!("{e:?}"))?;
    println!("NGAP UE Context Release Complete verified; CM-IDLE");
    std::thread::sleep(Duration::from_secs(1));
    let Action::Page {
        stmsi: page_id,
        tai: page_tai,
        targets,
        ..
    } = registry
        .page_signalling(b.amf_ue_id, Instant::now())
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("missing page".into());
    };
    if page_id.encode() != stmsi || targets != [assoc] {
        return Err("page correlation".into());
    }
    conn.send(
        0,
        &ng::encode_paging(&ng::Paging {
            stmsi,
            tais: vec![page_tai.encode()],
        })
        .map_err(|e| format!("{e:?}"))?,
    )?;
    println!("NGAP Paging sent for trusted TAI and 5G-S-TMSI");
    let r = conn.recv()?;
    let (initial, outer_stmsi) = nas::decode_initial_mobility_message(&r.payload)
        .map_err(|e| format!("initial mobility: {e:?}"))?;
    access.validate_mobility_location(&initial.location)?;
    if outer_stmsi.is_some_and(|id| id != stmsi) || initial.cause != nas::RrcCause::MtAccess {
        return Err("initial paging correlation".into());
    }
    let Action::RestoreUserPlane {
        binding: new,
        transaction: tx,
        sessions,
        ..
    } = registry
        .resume(
            assoc,
            initial.ran_ue_id,
            r.stream,
            tai,
            &initial.nas,
            Instant::now(),
        )
        .map_err(|e| format!("resume: {e:?}"))?
    else {
        return Err("unexpected mobility action".into());
    };
    if !sessions.is_empty() || new.amf_ue_id == b.amf_ue_id {
        return Err("unexpected resume resources".into());
    }
    let Action::SendServiceAccept { nas: accept, .. } = registry
        .restored(new, tx, Instant::now())
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("missing service accept".into());
    };
    conn.send(
        new.stream,
        &nas::encode_downlink_nas_transport(&nas::DownlinkNasTransport {
            amf_ue_id: new.amf_ue_id,
            ran_ue_id: new.ran_ue_id,
            nas: accept,
        })
        .map_err(|e| format!("{e:?}"))?,
    )?;
    println!(
        "Authenticated paging Service Request verified; protected Service Accept sent on fresh AMF NGAP ID"
    );
    std::thread::sleep(Duration::from_secs(3));
    Ok(())
}
