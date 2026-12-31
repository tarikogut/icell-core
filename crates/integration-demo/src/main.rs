#![forbid(unsafe_code)]
//! Uses synthetic fixture credentials and no sockets. This binary deliberately
//! does not attach a real UE, advertise a network, or claim real interoperability.

use icell_aka::{autn, derive_5g, milenage};
use icell_amf_nas::Controller;
use icell_auth::{AuthService, Subscriber};
use icell_gtpu::{Extension, Kind, Packet, PDU_SESSION_CONTAINER};
use icell_identity::{Guti, Suci};
use icell_mme_state::{Action as MmeAction, AttachLab, Event, Phase};
use icell_nas_accept::RegistrationAccept;
use icell_nas_auth::{
    self as nas, AuthenticationResponse, Message, RegistrationComplete, SecurityModeComplete,
};
use icell_nas_header::registration::{
    KeySetId, RegistrationKind, RegistrationRequest, RegistrationType,
};
use icell_nas_security::{derive_kamf, derive_nas_keys, Access, NasSecurity, Role};
use icell_nas_session::{Ambr, Body, IntegrityRate, SessionMessage};
use icell_nas_transport::{Direction, Transport};
use icell_session::{Authorization, DnnPolicy, Manager, RanPeer, SessionKey, Slice};
use std::net::Ipv4Addr;

fn ip(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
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

fn run(c: &icell_config::Config) -> Result<(), String> {
    macro_rules! step {
        ($e:expr) => {
            $e.map_err(|e| format!("{e:?}"))?
        };
    }
    let plmn = step!(c.network.plmn());
    println!(
        "Lab PLMN {}-{}, TAC {}, SST {}, DNN {}",
        c.network.mcc, c.network.mnc, c.network.tac, c.network.sst, c.subscriber.dnn
    );
    let snn = plmn.serving_network_name();
    let suci = step!(Suci::new_null(plmn.clone(), "0", &c.subscriber.msin));
    let supi = step!(suci.resolve_null());
    let (key, opc, sqn) = ([0x11; 16], [0x22; 16], [0, 0, 0, 0, 0, 1]);
    let mut auth = AuthService::new(1, 1, true);
    step!(auth.provision(step!(Subscriber::new(
        supi.clone(),
        key,
        opc,
        1,
        vec![snn.clone()]
    ))));
    let mut amf = Controller::default();
    let identity = suci.encode();
    let caps = [0x20, 0x20];
    let req = step!(RegistrationRequest::new(
        RegistrationType::new(RegistrationKind::Initial, false),
        KeySetId::NO_KEY,
        &identity,
        &[0x2e, 2, caps[0], caps[1]]
    ))
    .encode();
    let challenge = step!(amf.begin(&mut auth, &req, &snn));
    let Message::AuthenticationRequest(challenge) = step!(nas::decode(&challenge)) else {
        return Err("expected authentication request".into());
    };
    let m = milenage(&key, &opc, &challenge.rand, &sqn, &[0x80, 0]);
    if autn(&sqn, &[0x80, 0], &m) != challenge.autn {
        return Err("AUTN failed".into());
    }
    let k = step!(derive_5g(&m, &challenge.rand, &sqn, &snn));
    let res = step!(nas::encode(&Message::AuthenticationResponse(
        AuthenticationResponse {
            res_star: k.xres_star
        }
    )));
    let kamf = step!(derive_kamf(&k.kseaf, supi.imsi(), challenge.abba));
    let mut ue = NasSecurity::new_initial(
        step!(derive_nas_keys(&kamf, 2, 2)),
        Access::ThreeGpp,
        Role::Ue,
    );
    let smc = step!(amf.authentication_response(&mut auth, &res));
    step!(ue.unprotect_security_mode_command(&smc, 0, &caps));
    let complete = step!(nas::encode(&Message::SecurityModeComplete(
        SecurityModeComplete {
            imeisv: None,
            nas_message_container: Some(&req)
        }
    )));
    let sm_complete = step!(ue.protect_security_mode_complete(&complete));
    let accept = step!(RegistrationAccept::new(
        step!(Guti::new(
            plmn.clone(),
            c.network.amf_region_id,
            c.network.amf_set_id,
            c.network.amf_pointer,
            0x01020304
        )),
        plmn,
        c.network.tac_bytes(),
        icell_nas_accept::Slice {
            sst: c.network.sst,
            sd: None
        },
        1
    ));
    let reg = step!(amf.security_mode_complete(&sm_complete, &accept));
    if step!(RegistrationAccept::decode(&step!(ue.unprotect(&reg)))) != accept {
        return Err("registration accept mismatch".into());
    }
    let complete = step!(nas::encode(&Message::RegistrationComplete(
        RegistrationComplete::default()
    )));
    let reg_complete = step!(ue.protect(&complete));
    step!(amf.registration_complete(&reg_complete));
    if amf.registered_supi() != Some(&supi) {
        return Err("subscriber not registered".into());
    }
    println!(
        "5G: synthetic UE completed 5G-AKA, AES NAS security and protected Registration Complete"
    );
    let slice = Slice {
        sst: c.network.sst,
        sd: None,
    };
    let authorization = Authorization::from_trusted_policy(
        supi.clone(),
        step!(DnnPolicy::new(&c.subscriber.dnn, slice, 9)),
    );
    let mut prepaid = icell_charging::Engine::new(1, 8);
    let charging_id = format!("imsi-{}", supi.imsi());
    step!(prepaid.provision(&charging_id, 100));
    step!(prepaid.tariff(10, icell_charging::Unit::Octets, 1));
    step!(prepaid.tariff(20, icell_charging::Unit::Seconds, 2));
    step!(prepaid.tariff(30, icell_charging::Unit::Events, 3));
    let mut manager = step!(Manager::new(
        c.subscriber.ue_pool,
        c.subscriber.ue_prefix,
        4
    ));
    let sm = step!(SessionMessage {
        session_id: 1,
        transaction_id: 1,
        body: Body::EstablishmentRequest {
            integrity_uplink: IntegrityRate::Full,
            integrity_downlink: IntegrityRate::Full
        }
    }
    .encode());
    // Negative paths: reject other DNN and replay; fully roll back a failed RAN.
    let denied = step!(Transport {
        direction: Direction::Uplink,
        psi: 1,
        initial_request: true,
        dnn: Some(if c.subscriber.dnn == "ims" {
            "unauthorized".into()
        } else {
            "ims".into()
        }),
        slice: Some(icell_nas_transport::Slice {
            sst: c.network.sst,
            sd: None
        }),
        sm: &sm
    }
    .encode());
    let denied = step!(ue.protect(&denied));
    if !matches!(
        icell_smf_session::prepare(&mut amf, &mut manager, &denied, &authorization),
        Err(icell_smf_session::Error::Session(
            icell_session::Error::NotAuthorized
        ))
    ) {
        return Err("unauthorized DNN was not rejected".into());
    }
    if !matches!(
        icell_smf_session::prepare(&mut amf, &mut manager, &denied, &authorization),
        Err(icell_smf_session::Error::Nas(_))
    ) {
        return Err("replayed NAS was not rejected".into());
    }
    let ul = step!(Transport {
        direction: Direction::Uplink,
        psi: 1,
        initial_request: true,
        dnn: Some(c.subscriber.dnn.clone()),
        slice: Some(icell_nas_transport::Slice {
            sst: c.network.sst,
            sd: None
        }),
        sm: &sm
    }
    .encode());
    let failed_wire = step!(ue.protect(&ul));
    let failed = step!(icell_smf_session::prepare(
        &mut amf,
        &mut manager,
        &failed_wire,
        &authorization
    ));
    let failed_teid = failed.resources().upf_teid;
    let mut failed_quota = step!(icell_prepaid_data::Quota::reserve(
        &mut prepaid,
        &amf,
        failed.resources(),
        10,
        48
    ));
    if !matches!(
        icell_smf_session::confirm(
            &mut amf,
            &mut manager,
            failed,
            RanPeer {
                ip: Ipv4Addr::UNSPECIFIED,
                teid: 0
            },
            Ambr { unit: 6, value: 10 }
        ),
        Err(icell_smf_session::Error::Session(
            icell_session::Error::InvalidPeer
        ))
    ) || manager.active_by_teid(failed_teid).is_some()
    {
        return Err("invalid RAN was not rolled back".into());
    }
    step!(failed_quota.terminate(&mut prepaid));
    if prepaid.balance(&charging_id).map(|b| b.available) != Some(100) {
        return Err("failed setup charging refund mismatch".into());
    }
    let wire = step!(ue.protect(&ul));
    let pending = step!(icell_smf_session::prepare(
        &mut amf,
        &mut manager,
        &wire,
        &authorization
    ));
    let r = pending.resources();
    if manager.active_by_teid(r.upf_teid).is_some() {
        return Err("premature forwarding".into());
    }
    let mut quota = match icell_prepaid_data::Quota::reserve(&mut prepaid, &amf, r, 10, 48) {
        Ok(q) => q,
        Err(e) => {
            icell_smf_session::abort(&mut manager, pending);
            return Err(format!("initial credit rejected: {e:?}"));
        }
    };
    let ran = RanPeer {
        ip: c.ran.user_plane_peer,
        teid: 42,
    };
    let down = match icell_smf_session::confirm(
        &mut amf,
        &mut manager,
        pending,
        ran,
        Ambr { unit: 6, value: 10 },
    ) {
        Ok(d) => d,
        Err(e) => {
            step!(quota.terminate(&mut prepaid));
            return Err(format!("RAN failed: {e:?}"));
        }
    };
    let inner = step!(ue.unprotect(&down));
    let t = step!(Transport::decode(&inner));
    let a = step!(SessionMessage::decode(t.sm));
    let Body::EstablishmentAccept(a) = a.body else {
        return Err("expected PDU accept".into());
    };
    if a.ipv4 != r.ue_ipv4.octets() || a.qfi != r.default_qfi {
        return Err("PDU resource mismatch".into());
    }
    println!("5G: protected IPv4 PDU session accepted with simulated trusted RAN provisioning");
    let outside = Ipv4Addr::new(198, 51, 100, 1);
    let up = ip(r.ue_ipv4, outside);
    let qfi = [0x10, r.default_qfi];
    let gtp = step!(Packet {
        kind: Kind::GPdu,
        teid: r.upf_teid,
        sequence: None,
        n_pdu: None,
        extensions: vec![Extension {
            kind: PDU_SESSION_CONTAINER,
            content: &qfi
        }],
        payload: &up
    }
    .encode());
    if step!(quota.uplink(&manager, ran.ip, &gtp)) != up {
        return Err("uplink mismatch".into());
    }
    let reply = ip(outside, r.ue_ipv4);
    let dl = step!(quota.downlink(&manager, &reply));
    let decoded = step!(Packet::decode(&dl.datagram));
    if decoded.teid != ran.teid || decoded.payload != reply || dl.ran_ip != ran.ip {
        return Err("downlink mismatch".into());
    }
    if quota.remaining() != 0
        || !matches!(
            quota.uplink(&manager, ran.ip, &gtp),
            Err(icell_prepaid_data::Error::Exhausted)
        )
    {
        return Err("prepaid quota gate allowed overconsumption".into());
    }
    if step!(quota.renew(&mut prepaid, 24)).granted != 24 {
        return Err("OCS renew mismatch".into());
    }
    step!(quota.uplink(&manager, ran.ip, &gtp));
    step!(quota.terminate(&mut prepaid));
    if prepaid.balance(&charging_id)
        != Some(icell_charging::Balance {
            available: 28,
            reserved: 0,
            debited: 72,
        })
    {
        return Err("OCS settled balance mismatch".into());
    }
    println!("OCS: 48-octet grant enforced, reauthorization 24 octets, 72 credits settled, failed setup refunded");
    manager.release(&step!(SessionKey::new(supi, 1)));
    if icell_upf_packet::uplink(&manager, ran.ip, &gtp).is_ok() {
        return Err("released tunnel forwarded".into());
    }
    println!("5G: IPv4 GTP-U uplink/downlink verified in-process; released tunnel blocked");

    // Synthetic EPS message framing and trusted state events, no LTE radio.
    let frame = [
        0x07, 0x41, 0x71, 4, 0, 0, 0, 0, 2, 0, 0, 0, 4, 0x02, 1, 0xd0, 0x11,
    ];
    let (mut mme, action) = AttachLab::start(&frame).map_err(|e| format!("{e:?}"))?;
    if action != MmeAction::VerifyAuthentication {
        return Err("unexpected MME action".into());
    }
    // Independent synthetic LTE credentials, distinct from the 5G fixture.
    use icell_eps_auth_nas as eps;
    use icell_eps_security as sec;
    let (lte_key, lte_opc, lte_rand, lte_sqn, lte_amf) = (
        [0x31; 16],
        [0x32; 16],
        [0x33; 16],
        [0, 0, 0, 0, 0, 2],
        [0x80, 0],
    );
    let network = milenage(&lte_key, &lte_opc, &lte_rand, &lte_sqn, &lte_amf);
    let challenge = step!(eps::encode_authentication_request(
        0,
        &lte_rand,
        &autn(&lte_sqn, &lte_amf, &network)
    ));
    let request = step!(eps::decode_authentication_request(&challenge));
    let ue_m = milenage(&lte_key, &lte_opc, request.rand, &lte_sqn, &lte_amf);
    if &autn(&lte_sqn, &lte_amf, &ue_m) != request.autn {
        return Err("EPS AUTN failed".into());
    }
    let response = step!(eps::encode_authentication_response(&ue_m.res));
    if step!(eps::decode_authentication_response(&response)) != network.res {
        return Err("EPS AKA response mismatch".into());
    }
    if mme.advance(Event::AuthenticationVerified) != MmeAction::EstablishSecurity {
        return Err("unexpected EPS authentication state".into());
    }
    let concealed: [u8; 6] = request.autn[..6]
        .try_into()
        .map_err(|_| "invalid EPS AUTN length")?;
    let network_kasme = step!(sec::derive_kasme(
        &network.ck,
        &network.ik,
        &c.network.mcc,
        &c.network.mnc,
        &concealed
    ));
    let ue_kasme = step!(sec::derive_kasme(
        &ue_m.ck,
        &ue_m.ik,
        &c.network.mcc,
        &c.network.mnc,
        &concealed
    ));
    let mut mme_sec = sec::EpsSecurity::new_initial(
        step!(sec::derive_nas_keys(&network_kasme, 2, 2)),
        sec::Role::Mme,
    );
    let mut ue_sec =
        sec::EpsSecurity::new_initial(step!(sec::derive_nas_keys(&ue_kasme, 2, 2)), sec::Role::Ue);
    let command = step!(eps::encode_security_mode_command(0, &caps, false));
    let protected = step!(mme_sec.protect_security_mode_command(&command));
    let plaintext = step!(ue_sec.unprotect_security_mode_command(&protected, 0, &caps));
    step!(eps::decode_security_mode_command(&plaintext));
    let complete = step!(eps::encode_security_mode_complete(None));
    let protected = step!(ue_sec.protect_security_mode_complete(&complete));
    let decoded = step!(mme_sec.unprotect_security_mode_complete(&protected));
    step!(eps::decode_security_mode_complete(&decoded));
    if !mme_sec.is_active()
        || !ue_sec.is_active()
        || mme.advance(Event::SecurityEstablished) != MmeAction::CheckSubscription
    {
        return Err("EPS security did not activate".into());
    }
    println!("LTE: synthetic EPS AKA, KASME and protected NAS Security Mode verified");
    for event in [
        Event::SubscriptionAuthorized,
        Event::SessionCreated,
        Event::RadioContextReady,
        Event::UeAttachComplete,
        Event::BearerModified,
    ] {
        if matches!(mme.advance(event), MmeAction::Reject { .. }) {
            return Err("synthetic attach rejected".into());
        }
    }
    if mme.phase() != Phase::LabComplete {
        return Err("unexpected LTE attach state".into());
    }
    println!("LTE: synthetic MME attach workflow reached LabComplete (remaining bearer/radio events simulated)");
    use icell_charging::{Phase as ChargePhase, Request as ChargeRequest, Unit as ChargeUnit};
    let voice = ChargeRequest {
        session_id: "synthetic-voice".into(),
        subscriber: charging_id.clone(),
        rating_group: 20,
        unit: ChargeUnit::Seconds,
        phase: ChargePhase::Initial,
        number: 0,
        used: 0,
        requested: 5,
    };
    step!(prepaid.apply(voice.clone()));
    step!(prepaid.apply(ChargeRequest {
        phase: ChargePhase::Terminate,
        number: 1,
        used: 3,
        requested: 0,
        ..voice
    }));
    let sms = ChargeRequest {
        session_id: "synthetic-sms".into(),
        subscriber: charging_id.clone(),
        rating_group: 30,
        unit: ChargeUnit::Events,
        phase: ChargePhase::Event,
        number: 0,
        used: 0,
        requested: 2,
    };
    let result = step!(prepaid.apply(sms.clone()));
    if step!(prepaid.apply(sms)) != result
        || prepaid.balance(&charging_id)
            != Some(icell_charging::Balance {
                available: 16,
                reserved: 0,
                debited: 84,
            })
    {
        return Err("voice/event rating mismatch".into());
    }
    println!("OCS: synthetic voice duration and SMS events rated; replay did not double debit");
    println!(
        "Result: offline lab fixtures passed; this executable does not test external UE interoperability"
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    match icell_config::Config::from_cli()
        .map_err(|e| e.to_string())
        .and_then(|c| run(&c))
    {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lab failed: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn integrated_synthetic_registration_session_and_data() {
        super::run(&icell_config::Config::example().unwrap()).unwrap();
        super::run(
            &icell_config::Config::parse(include_bytes!(
                "../../../config/integration-001-001.json"
            ))
            .unwrap(),
        )
        .unwrap();
    }
}
