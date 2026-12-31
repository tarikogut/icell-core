#![forbid(unsafe_code)]
//! Isolated NAS registration controller: strict fresh initial registration,
//! 5G-AKA, AES NAS SMC and Registration Accept/Complete. No NGAP/SBI transport,
//! retransmission, roaming, real GUTI allocation or real subscriber storage.

use icell_amf_state::{Action, AttemptId, RegistrationMachine, State, VerifiedOutcome};
use icell_auth::{AuthBackend, ChallengeId};
use icell_identity::{MobileIdentity, Supi};
use icell_nas_accept::RegistrationAccept;
use icell_nas_auth::{self as nas, AuthenticationRequest, Message, NgKsi, SecurityModeCommand};
use icell_nas_header::registration::RegistrationRequest;
use icell_nas_security::{derive_kamf, derive_kgnb, derive_nas_keys, Access, NasSecurity, Role};
use zeroize::Zeroizing;

const ABBA: [u8; 2] = [0, 0];
const KSI: NgKsi = NgKsi {
    mapped: false,
    id: 0,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NasCodec(nas::Error),
    Request(icell_nas_header::registration::Error),
    Identity(icell_identity::Error),
    UnsupportedIdentity,
    MissingCapabilities,
    UnsupportedAlgorithms,
    Authentication(icell_auth::Error),
    Workflow(icell_amf_state::Error),
    Security(icell_nas_security::Error),
    UnexpectedMessage,
    UnsupportedRegistration,
}

#[derive(Default)]
pub struct Controller {
    workflow: RegistrationMachine,
    pending: Option<(AttemptId, ChallengeId, [u8; 16], [u8; 16], Supi)>,
    resync_attempted: bool,
    security: Option<NasSecurity>,
    capabilities: Vec<u8>,
    authenticated_supi: Option<Supi>,
    initial_registration: Option<Zeroizing<Vec<u8>>>,
    pending_kamf: Option<Zeroizing<[u8; 32]>>,
    access_key: Option<Zeroizing<[u8; 32]>>,
}

/// Ensure the integrity-protected replay agrees with every field already sent
/// in the initial message. TS 24.501 4.4.6 permits extra non-cleartext IEs in
/// the complete message. This lab only interprets identity/security capability;
/// unknown IE framing and duplicate tags are rejected by the bounded parser.
fn check_initial_replay(initial: &[u8], replay: &[u8]) -> Result<(), Error> {
    if replay.len() > nas::MAX_MESSAGE_LEN {
        return Err(Error::UnsupportedRegistration);
    }
    let original = RegistrationRequest::decode(initial).map_err(Error::Request)?;
    let complete = RegistrationRequest::decode(replay).map_err(Error::Request)?;
    if original.registration_type != complete.registration_type
        || original.key_set != complete.key_set
        || original.mobile_identity() != complete.mobile_identity()
    {
        return Err(Error::UnsupportedRegistration);
    }
    let mut seen = [false; 256];
    let mut protected = Vec::new();
    for ie in complete.optional_ies() {
        let ie = ie.map_err(Error::Request)?;
        if seen[ie.iei as usize] || ie.iei == 0x71 {
            return Err(Error::UnsupportedRegistration);
        }
        seen[ie.iei as usize] = true;
        protected.push(ie);
    }
    for ie in original.optional_ies() {
        let ie = ie.map_err(Error::Request)?;
        let Some(other) = protected.iter().find(|v| v.iei == ie.iei) else {
            return Err(Error::UnsupportedRegistration);
        };
        if *other != ie {
            return Err(Error::UnsupportedRegistration);
        }
    }
    // Cleartext security capability/identity/context-related IEs cannot be
    // silently introduced by the replay either. Fresh lab supports no nested
    // EPS/NAS context, GUTI recovery, or prior UE status as a new cleartext IE.
    for v in protected
        .iter()
        .filter(|v| matches!(v.iei, 0x2e | 0x77 | 0x2b | 0x70))
    {
        if !original
            .optional_ies()
            .any(|ie| ie.is_ok_and(|ie| ie.iei == v.iei))
        {
            return Err(Error::UnsupportedRegistration);
        }
    }
    Ok(())
}

impl Controller {
    pub fn state(&self) -> State {
        self.workflow.state()
    }

    pub fn begin(
        &mut self,
        auth: &mut dyn AuthBackend,
        packet: &[u8],
        serving_network: &str,
    ) -> Result<Vec<u8>, Error> {
        if packet.len() > nas::MAX_MESSAGE_LEN {
            return Err(Error::UnsupportedRegistration);
        }
        let req = RegistrationRequest::decode(packet).map_err(Error::Request)?;
        let mut capability = None;
        let mut seen = [false; 256];
        for ie in req.optional_ies() {
            let ie = ie.map_err(Error::Request)?;
            if seen[ie.iei as usize] || ie.iei == 0x71 {
                return Err(Error::UnsupportedRegistration);
            }
            seen[ie.iei as usize] = true;
            if ie.iei == 0x2e {
                if capability.is_some() {
                    return Err(Error::UnsupportedRegistration);
                }
                capability = Some(ie.value);
            }
        }
        let caps = capability.ok_or(Error::MissingCapabilities)?;
        // Only NEA2/NIA2 negotiated and replayed exactly; no algorithm downgrade.
        if caps.len() < 2 || caps[0] & 0x20 == 0 || caps[1] & 0x20 == 0 {
            return Err(Error::UnsupportedAlgorithms);
        }
        let MobileIdentity::Suci(suci) =
            MobileIdentity::decode(req.mobile_identity()).map_err(Error::Identity)?
        else {
            return Err(Error::UnsupportedIdentity);
        };
        let Action::BeginPrimaryAuthentication(attempt) =
            self.workflow.begin(req).map_err(Error::Workflow)?
        else {
            return Err(Error::UnexpectedMessage);
        };
        let challenge = match auth.begin(&suci, serving_network) {
            Ok(c) => c,
            Err(e) => {
                let _ = self.workflow.abort(attempt);
                return Err(Error::Authentication(e));
            }
        };
        let expected_supi = suci.resolve_null().map_err(Error::Identity)?;
        self.resync_attempted = false;
        self.pending = Some((
            attempt,
            challenge.id,
            challenge.rand,
            challenge.hxres_star,
            expected_supi,
        ));
        self.capabilities = caps.to_vec();
        self.initial_registration = Some(Zeroizing::new(packet.to_vec()));
        nas::encode(&Message::AuthenticationRequest(AuthenticationRequest {
            ngksi: KSI,
            abba: &ABBA,
            rand: challenge.rand,
            autn: challenge.autn,
        }))
        .map_err(Error::NasCodec)
    }

    pub fn authentication_response(
        &mut self,
        auth: &mut dyn AuthBackend,
        packet: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (attempt, challenge, rand, hxres, expected_supi) =
            self.pending.clone().ok_or(Error::UnexpectedMessage)?;
        let msg = nas::decode(packet).map_err(Error::NasCodec)?;
        let Message::AuthenticationResponse(response) = msg else {
            if let Message::AuthenticationFailure(failure) = msg {
                if failure.cause == 21 && !self.resync_attempted {
                    self.resync_attempted = true;
                    if let Some(auts) = failure.auts {
                        match auth.resync(challenge, &rand, &auts) {
                            Ok(c) if c.id != challenge && c.rand != rand => {
                                self.pending =
                                    Some((attempt, c.id, c.rand, c.hxres_star, expected_supi));
                                return nas::encode(&Message::AuthenticationRequest(
                                    AuthenticationRequest {
                                        ngksi: KSI,
                                        abba: &ABBA,
                                        rand: c.rand,
                                        autn: c.autn,
                                    },
                                ))
                                .map_err(Error::NasCodec);
                            }
                            _ => {}
                        }
                    }
                }
                auth.cancel(challenge);
                self.pending = None;
                self.initial_registration = None;
                let _ = self
                    .workflow
                    .authentication_verified(attempt, VerifiedOutcome::Failure);
            }
            return Err(Error::UnexpectedMessage);
        };
        self.pending = None;
        if !icell_aka::verify_res_star(&hxres, &icell_aka::hres_star(&rand, &response.res_star)) {
            auth.cancel(challenge);
            self.initial_registration = None;
            let _ = self
                .workflow
                .authentication_verified(attempt, VerifiedOutcome::Failure);
            return Err(Error::Authentication(
                icell_auth::Error::AuthenticationFailed,
            ));
        }
        let authenticated = match auth.finish(challenge, &response.res_star) {
            Ok(a) => a,
            Err(e) => {
                self.initial_registration = None;
                let _ = self
                    .workflow
                    .authentication_verified(attempt, VerifiedOutcome::Failure);
                return Err(Error::Authentication(e));
            }
        };
        if authenticated.supi() != &expected_supi {
            self.initial_registration = None;
            let _ = self
                .workflow
                .authentication_verified(attempt, VerifiedOutcome::Failure);
            return Err(Error::Authentication(
                icell_auth::Error::AuthenticationFailed,
            ));
        }
        let result = (|| {
            let kamf = Zeroizing::new(
                derive_kamf(authenticated.kseaf(), authenticated.supi().imsi(), &ABBA)
                    .map_err(Error::Security)?,
            );
            let keys = derive_nas_keys(&kamf, 2, 2).map_err(Error::Security)?;
            let mut security = NasSecurity::new_initial(keys, Access::ThreeGpp, Role::Amf);
            let command = nas::encode(&Message::SecurityModeCommand(SecurityModeCommand {
                ciphering: 2,
                integrity: 2,
                ngksi: KSI,
                ue_security_capabilities: &self.capabilities,
                imeisv_requested: None,
                // TS 24.501 5.4.2.2: RINMR requests the complete original
                // request in SMC Complete when initial NAS was unprotected.
                additional_security_info: Some(0x02),
            }))
            .map_err(Error::NasCodec)?;
            let protected = security
                .protect_security_mode_command(&command)
                .map_err(Error::Security)?;
            let Action::StartNasSecurityMode(_) = self
                .workflow
                .authentication_verified(attempt, VerifiedOutcome::Success)
                .map_err(Error::Workflow)?
            else {
                return Err(Error::UnexpectedMessage);
            };
            self.pending_kamf = Some(kamf);
            self.security = Some(security);
            self.authenticated_supi = Some(authenticated.supi().clone());
            Ok(protected)
        })();
        if result.is_err() {
            let _ = self.workflow.abort(attempt);
            self.security = None;
            self.authenticated_supi = None;
            self.initial_registration = None;
            self.pending_kamf = None;
            self.access_key = None;
        }
        result
    }

    pub fn security_mode_complete(
        &mut self,
        packet: &[u8],
        accept: &RegistrationAccept,
    ) -> Result<Vec<u8>, Error> {
        let State::AwaitingSecurityMode(attempt) = self.workflow.state() else {
            return Err(Error::UnexpectedMessage);
        };
        let security = self.security.as_mut().ok_or(Error::UnexpectedMessage)?;
        let before = security.rx_count();
        let plaintext = match security.unprotect_security_mode_complete(packet) {
            Ok(plain) => Zeroizing::new(plain),
            Err(error) => {
                // A MAC-valid malformed message consumes COUNT. Abort the
                // context rather than leaving a half-activated state; a forged
                // message with unchanged COUNT can be discarded and retried.
                if security.rx_count() != before {
                    let _ = self.workflow.abort(attempt);
                    self.security = None;
                    self.authenticated_supi = None;
                    self.initial_registration = None;
                    self.pending_kamf = None;
                    self.access_key = None;
                }
                return Err(Error::Security(error));
            }
        };
        let result = (|| {
            let Message::SecurityModeComplete(complete) =
                nas::decode(&plaintext).map_err(Error::NasCodec)?
            else {
                return Err(Error::UnexpectedMessage);
            };
            // IMEISV identity was not requested. Require the original Registration
            // Request in the authenticated encrypted NAS container (RINMR).
            if complete.imeisv.is_some() {
                return Err(Error::UnsupportedRegistration);
            }
            let original = self
                .initial_registration
                .as_ref()
                .ok_or(Error::UnexpectedMessage)?;
            let replay = complete
                .nas_message_container
                .ok_or(Error::UnsupportedRegistration)?;
            check_initial_replay(original, replay)?;
            let kamf = self.pending_kamf.take().ok_or(Error::UnexpectedMessage)?;
            let ul_count = security
                .rx_count()
                .checked_sub(1)
                .ok_or(Error::UnexpectedMessage)?;
            let kgnb = Zeroizing::new(derive_kgnb(&kamf, ul_count).map_err(Error::Security)?);
            let protected = security
                .protect(&accept.encode())
                .map_err(Error::Security)?;
            let Action::SendProtectedRegistrationAccept(_) = self
                .workflow
                .security_mode_verified(attempt, VerifiedOutcome::Success)
                .map_err(Error::Workflow)?
            else {
                return Err(Error::UnexpectedMessage);
            };
            self.access_key = Some(kgnb);
            self.initial_registration = None;
            Ok(protected)
        })();
        if result.is_err() {
            let _ = self.workflow.abort(attempt);
            self.security = None;
            self.authenticated_supi = None;
            self.initial_registration = None;
            self.pending_kamf = None;
            self.access_key = None;
        }
        result
    }

    /// Single-use derived K_gNB for the trusted NGAP control-plane sender.
    /// Available only after integrity-protected SMC Complete and replay validation.
    /// Never log the key; transport caller must securely deliver it to the gNB.
    pub fn take_access_security_key(&mut self) -> Option<Zeroizing<[u8; 32]>> {
        if matches!(
            self.workflow.state(),
            State::AwaitingRegistrationComplete(_) | State::Registered(_)
        ) {
            self.access_key.take()
        } else {
            None
        }
    }
    /// Previously replayed security capabilities verified by the NAS SMC.
    pub fn verified_ue_security_capabilities(&self) -> Option<&[u8]> {
        if matches!(
            self.workflow.state(),
            State::AwaitingRegistrationComplete(_) | State::Registered(_)
        ) {
            Some(&self.capabilities)
        } else {
            None
        }
    }

    /// Only exposes the subscriber identity after the protected registration
    /// procedure has completed. Never interpret a packet identity as verified.
    pub fn registered_supi(&self) -> Option<&Supi> {
        if matches!(self.workflow.state(), State::Registered(_)) {
            self.authenticated_supi.as_ref()
        } else {
            None
        }
    }

    /// Transfer the exact active NAS security context after verified Registration
    /// Complete; no key/COUNT reconstruction. This consumes the controller's
    /// authenticated identity and security and cannot be repeated.
    pub fn take_registered_context(&mut self) -> Option<(Supi, NasSecurity)> {
        if self.registered_supi().is_none()
            || !self.security.as_ref().is_some_and(NasSecurity::is_active)
        {
            return None;
        }
        Some((self.authenticated_supi.take()?, self.security.take()?))
    }

    /// Accept a protected inner 5GMM message for an already registered context.
    /// The receiving procedure must still validate its message type and body.
    pub fn open_registered_nas(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        if self.registered_supi().is_none() {
            return Err(Error::UnexpectedMessage);
        }
        self.security
            .as_mut()
            .ok_or(Error::UnexpectedMessage)?
            .unprotect(packet)
            .map_err(Error::Security)
    }

    /// Protect a valid downlink NAS message under the already registered context.
    pub fn protect_registered_nas(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if self.registered_supi().is_none() {
            return Err(Error::UnexpectedMessage);
        }
        self.security
            .as_mut()
            .ok_or(Error::UnexpectedMessage)?
            .protect(plain)
            .map_err(Error::Security)
    }

    pub fn registration_complete(&mut self, packet: &[u8]) -> Result<(), Error> {
        let State::AwaitingRegistrationComplete(attempt) = self.workflow.state() else {
            return Err(Error::UnexpectedMessage);
        };
        let security = self.security.as_mut().ok_or(Error::UnexpectedMessage)?;
        let before = security.rx_count();
        let plaintext = match security.unprotect(packet) {
            Ok(plain) => Zeroizing::new(plain),
            Err(error) => {
                if security.rx_count() != before {
                    let _ = self.workflow.abort(attempt);
                    self.security = None;
                    self.authenticated_supi = None;
                    self.access_key = None;
                }
                return Err(Error::Security(error));
            }
        };
        let result = (|| {
            let Message::RegistrationComplete(complete) =
                nas::decode(&plaintext).map_err(Error::NasCodec)?
            else {
                return Err(Error::UnexpectedMessage);
            };
            if complete.sor_acknowledgement.is_some() {
                return Err(Error::UnsupportedRegistration);
            }
            self.workflow
                .registration_complete_verified(attempt)
                .map_err(Error::Workflow)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.workflow.abort(attempt);
            self.security = None;
            self.authenticated_supi = None;
            self.access_key = None;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_aka::{autn, derive_5g, milenage};
    use icell_auth::Subscriber;
    use icell_identity::{Guti, Plmn, Suci};
    use icell_nas_accept::Slice;
    use icell_nas_auth::{AuthenticationResponse, RegistrationComplete, SecurityModeComplete};
    use icell_nas_header::registration::{KeySetId, RegistrationKind, RegistrationType};

    const KEY: [u8; 16] = [0x11; 16];
    const OPC: [u8; 16] = [0x22; 16];
    const SQN: [u8; 6] = [0, 0, 0, 0, 0, 1];
    const AMF: [u8; 2] = [0x80, 0];
    const CAPS: [u8; 2] = [0x20, 0x20];

    fn setup(caps: &[u8]) -> (icell_auth::AuthService, Vec<u8>, RegistrationAccept, String) {
        let plmn = Plmn::new("999", "70").unwrap();
        let snn = plmn.serving_network_name();
        let suci = Suci::new_null(plmn.clone(), "0", "1234567890").unwrap();
        let supi = suci.resolve_null().unwrap();
        let mut auth = icell_auth::AuthService::new(1, 1, true);
        auth.provision(Subscriber::new(supi, KEY, OPC, 1, vec![snn.clone()]).unwrap())
            .unwrap();
        let identity = suci.encode();
        let mut ies = vec![];
        if !caps.is_empty() {
            ies.extend_from_slice(&[0x2e, caps.len() as u8]);
            ies.extend_from_slice(caps);
        }
        let req = RegistrationRequest::new(
            RegistrationType::new(RegistrationKind::Initial, false),
            KeySetId::NO_KEY,
            &identity,
            &ies,
        )
        .unwrap()
        .encode();
        let accept = RegistrationAccept::new(
            Guti::new(plmn.clone(), 1, 1, 1, 0x01020304).unwrap(),
            plmn,
            [0, 0, 1],
            Slice { sst: 1, sd: None },
            1,
        )
        .unwrap();
        (auth, req, accept, snn)
    }

    fn challenge_response(challenge: &[u8], snn: &str) -> (Vec<u8>, NasSecurity) {
        let Message::AuthenticationRequest(c) = nas::decode(challenge).unwrap() else {
            panic!("not AUTH REQUEST")
        };
        let m = milenage(&KEY, &OPC, &c.rand, &SQN, &AMF);
        assert_eq!(autn(&SQN, &AMF, &m), c.autn);
        assert_eq!(c.abba, &ABBA);
        let keys = derive_5g(&m, &c.rand, &SQN, snn).unwrap();
        let res = nas::encode(&Message::AuthenticationResponse(AuthenticationResponse {
            res_star: keys.xres_star,
        }))
        .unwrap();
        let kamf = Zeroizing::new(derive_kamf(&keys.kseaf, "999701234567890", &ABBA).unwrap());
        let security = NasSecurity::new_initial(
            derive_nas_keys(&kamf, 2, 2).unwrap(),
            Access::ThreeGpp,
            Role::Ue,
        );
        (res, security)
    }

    #[test]
    fn full_synthetic_nas_registration_crypto_exchange() {
        let (mut auth, req, accept, snn) = setup(&CAPS);
        let mut amf = Controller::default();
        let c = amf.begin(&mut auth, &req, &snn).unwrap();
        let (res, mut ue) = challenge_response(&c, &snn);
        let smc = amf.authentication_response(&mut auth, &res).unwrap();
        assert_eq!(smc[1], 3);
        let plain = ue.unprotect_security_mode_command(&smc, 0, &CAPS).unwrap();
        assert!(matches!(
            nas::decode(&plain).unwrap(),
            Message::SecurityModeCommand(_)
        ));
        let complete = nas::encode(&Message::SecurityModeComplete(SecurityModeComplete {
            imeisv: None,
            nas_message_container: Some(&req),
        }))
        .unwrap();
        let sm_complete = ue.protect_security_mode_complete(&complete).unwrap();
        assert_eq!(sm_complete[1], 4);
        let reg_accept = amf.security_mode_complete(&sm_complete, &accept).unwrap();
        assert_eq!(reg_accept[1], 2);
        assert_eq!(
            RegistrationAccept::decode(&ue.unprotect(&reg_accept).unwrap()).unwrap(),
            accept
        );
        let reg_complete = ue
            .protect(
                &nas::encode(&Message::RegistrationComplete(
                    RegistrationComplete::default(),
                ))
                .unwrap(),
            )
            .unwrap();
        amf.registration_complete(&reg_complete).unwrap();
        assert!(matches!(amf.state(), State::Registered(_)));
        assert_eq!(
            amf.registration_complete(&reg_complete),
            Err(Error::UnexpectedMessage)
        );
    }

    #[test]
    fn wrong_response_or_capability_fails_closed() {
        for caps in [&[][..], &[0x80, 0x80][..]] {
            let (mut auth, req, _, snn) = setup(caps);
            let mut amf = Controller::default();
            assert!(amf.begin(&mut auth, &req, &snn).is_err());
            assert_eq!(amf.state(), State::Deregistered);
        }
        let (mut auth, req, _, snn) = setup(&CAPS);
        let mut amf = Controller::default();
        let c = amf.begin(&mut auth, &req, &snn).unwrap();
        let (mut res, _) = challenge_response(&c, &snn);
        *res.last_mut().unwrap() ^= 1;
        assert_eq!(
            amf.authentication_response(&mut auth, &res),
            Err(Error::Authentication(
                icell_auth::Error::AuthenticationFailed
            ))
        );
        assert_eq!(amf.state(), State::Deregistered);
    }

    #[test]
    fn forged_complete_does_not_advance_state() {
        let (mut auth, req, accept, snn) = setup(&CAPS);
        let mut amf = Controller::default();
        let c = amf.begin(&mut auth, &req, &snn).unwrap();
        let (res, mut ue) = challenge_response(&c, &snn);
        let smc = amf.authentication_response(&mut auth, &res).unwrap();
        ue.unprotect_security_mode_command(&smc, 0, &CAPS).unwrap();
        let mut packet = ue.protect_security_mode_complete(&[0x7e, 0, 0x5e]).unwrap();
        packet[3] ^= 1;
        assert!(amf.security_mode_complete(&packet, &accept).is_err());
        assert!(matches!(amf.state(), State::AwaitingSecurityMode(_)));
        assert!(amf.registration_complete(&packet).is_err());
    }
    #[test]
    fn smc_replay_mandatory_and_tamper_fail_closed() {
        for kind in [0, 1, 2] {
            let (mut auth, req, accept, snn) = setup(&CAPS);
            let mut amf = Controller::default();
            let c = amf.begin(&mut auth, &req, &snn).unwrap();
            let (res, mut ue) = challenge_response(&c, &snn);
            let smc = amf.authentication_response(&mut auth, &res).unwrap();
            assert!(amf.take_access_security_key().is_none());
            let command = ue.unprotect_security_mode_command(&smc, 0, &CAPS).unwrap();
            let Message::SecurityModeCommand(command) = nas::decode(&command).unwrap() else {
                panic!()
            };
            assert_eq!(command.additional_security_info, Some(2));
            let mut changed = req.clone();
            if kind == 1 {
                let last = changed.len() - 1;
                changed[last] ^= 0x80;
            }
            if kind == 2 {
                changed[3] ^= 8;
            }
            let container = if kind == 0 {
                None
            } else {
                Some(changed.as_slice())
            };
            let plain = nas::encode(&Message::SecurityModeComplete(SecurityModeComplete {
                imeisv: None,
                nas_message_container: container,
            }))
            .unwrap();
            let packet = ue.protect_security_mode_complete(&plain).unwrap();
            assert_eq!(
                amf.security_mode_complete(&packet, &accept),
                Err(Error::UnsupportedRegistration)
            );
            assert_eq!(amf.state(), State::Deregistered);
            assert!(amf.take_access_security_key().is_none());
            assert!(amf.verified_ue_security_capabilities().is_none());
        }
    }
    #[test]
    fn protected_additional_registration_ie_and_key_export() {
        let (mut auth, req, accept, snn) = setup(&CAPS);
        let mut amf = Controller::default();
        let c = amf.begin(&mut auth, &req, &snn).unwrap();
        let (res, mut ue) = challenge_response(&c, &snn);
        let smc = amf.authentication_response(&mut auth, &res).unwrap();
        ue.unprotect_security_mode_command(&smc, 0, &CAPS).unwrap();
        let mut expanded = req.clone();
        expanded.extend_from_slice(&[0x10, 1, 0]);
        let plain = nas::encode(&Message::SecurityModeComplete(SecurityModeComplete {
            imeisv: None,
            nas_message_container: Some(&expanded),
        }))
        .unwrap();
        let packet = ue.protect_security_mode_complete(&plain).unwrap();
        amf.security_mode_complete(&packet, &accept).unwrap();
        assert_eq!(
            amf.verified_ue_security_capabilities(),
            Some(CAPS.as_slice())
        );
        assert!(amf.take_access_security_key().is_some());
        assert!(amf.take_access_security_key().is_none());
    }
}
