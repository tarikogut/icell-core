#![forbid(unsafe_code)]
//! Uses synthetic fixture credentials and no sockets. This binary deliberately
//! does not attach a real UE, advertise a network, or claim full registration.

use icell_aka::{autn, derive_5g, milenage};
use icell_amf_lab::Session;
use icell_amf_state::{Action as AmfAction, State};
use icell_auth::{AuthService, Subscriber};
use icell_identity::{Plmn, Suci};
use icell_mme_state::{Action as MmeAction, AttachLab, Event, Phase};
use icell_nas_header::registration::{
    KeySetId, RegistrationKind, RegistrationRequest, RegistrationType,
};

fn run() -> Result<(), String> {
    let err = |e| format!("{e:?}");
    let plmn = Plmn::new("999", "70").map_err(err)?;
    let snn = plmn.serving_network_name();
    let suci = Suci::new_null(plmn, "0", "1234567890").map_err(|e| format!("{e:?}"))?;
    let supi = suci.resolve_null().map_err(|e| format!("{e:?}"))?;
    // Synthetic fixed laboratory fixture; not operator or SIM credentials.
    let key = [0x11; 16];
    let opc = [0x22; 16];
    let sqn = [0, 0, 0, 0, 0, 1];
    let auth_management = [0x80, 0];
    let mut auth = AuthService::new(1, 1, true);
    auth.provision(
        Subscriber::new(supi, key, opc, 1, vec![snn.clone()]).map_err(|e| format!("{e:?}"))?,
    )
    .map_err(|e| format!("{e:?}"))?;
    let identity = suci.encode();
    let registration = RegistrationRequest::new(
        RegistrationType::new(RegistrationKind::Initial, false),
        KeySetId::NO_KEY,
        &identity,
        &[],
    )
    .map_err(|e| format!("{e:?}"))?
    .encode();
    let mut amf = Session::default();
    let c = amf
        .begin(&mut auth, &registration, &snn)
        .map_err(|e| format!("{e:?}"))?;
    let m = milenage(&key, &opc, &c.rand, &sqn, &auth_management);
    if autn(&sqn, &auth_management, &m) != c.autn {
        return Err("synthetic UE rejected AUTN".into());
    }
    let ue = derive_5g(&m, &c.rand, &sqn, &snn).map_err(|e| format!("{e:?}"))?;
    if !matches!(
        amf.answer(&mut auth, &ue.xres_star)
            .map_err(|e| format!("{e:?}"))?,
        AmfAction::StartNasSecurityMode(_)
    ) || !matches!(amf.state(), State::AwaitingSecurityMode(_))
    {
        return Err("unexpected registration state".into());
    }
    println!("5G: synthetic 5G-AKA confirmed; AMF awaits NAS Security Mode (not registered)");

    // Synthetic EPS message framing and trusted state events, no LTE radio.
    let frame = [
        0x07, 0x41, 0x71, 4, 0, 0, 0, 0, 2, 0, 0, 0, 4, 0x02, 1, 0xd0, 0x11,
    ];
    let (mut mme, action) = AttachLab::start(&frame).map_err(|e| format!("{e:?}"))?;
    if action != MmeAction::VerifyAuthentication {
        return Err("unexpected MME action".into());
    }
    for event in [
        Event::AuthenticationVerified,
        Event::SecurityEstablished,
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
    println!("LTE: synthetic MME attach workflow reached LabComplete (no real AKA, NAS security or S1AP)");
    println!(
        "Result: offline lab fixtures passed; real network interoperability remains unverified"
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lab failed: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
