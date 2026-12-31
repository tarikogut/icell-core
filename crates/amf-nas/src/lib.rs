#![forbid(unsafe_code)]
//! Isolated NAS registration controller: strict fresh initial registration,
//! 5G-AKA, AES NAS SMC and Registration Accept/Complete. No NGAP/SBI transport,
//! retransmission, roaming, real GUTI allocation or real subscriber storage.

use icell_amf_state::{Action, AttemptId, RegistrationMachine, State, VerifiedOutcome};
use icell_auth::{AuthService, ChallengeId};
use icell_identity::{MobileIdentity, Supi};
use icell_nas_accept::RegistrationAccept;
use icell_nas_auth::{self as nas, AuthenticationRequest, Message, NgKsi, SecurityModeCommand};
use icell_nas_header::registration::RegistrationRequest;
use icell_nas_security::{derive_kamf, derive_nas_keys, Access, NasSecurity, Role};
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
    pending: Option<(AttemptId, ChallengeId)>,
    security: Option<NasSecurity>,
    capabilities: Vec<u8>,
    authenticated_supi: Option<Supi>,
}

impl Controller {
    pub fn state(&self) -> State {
        self.workflow.state()
    }

    pub fn begin(
        &mut self,
        auth: &mut AuthService,
        packet: &[u8],
        serving_network: &str,
    ) -> Result<Vec<u8>, Error> {
        let req = RegistrationRequest::decode(packet).map_err(Error::Request)?;
        let mut capability = None;
        for ie in req.optional_ies() {
            let ie = ie.map_err(Error::Request)?;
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
        self.pending = Some((attempt, challenge.id));
        self.capabilities = caps.to_vec();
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
        auth: &mut AuthService,
        packet: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (attempt, challenge) = self.pending.ok_or(Error::UnexpectedMessage)?;
        let msg = nas::decode(packet).map_err(Error::NasCodec)?;
        let Message::AuthenticationResponse(response) = msg else {
            if let Message::AuthenticationFailure(_) = msg {
                auth.cancel(challenge);
                self.pending = None;
                let _ = self
                    .workflow
                    .authentication_verified(attempt, VerifiedOutcome::Failure);
            }
            return Err(Error::UnexpectedMessage);
        };
        self.pending = None;
        let authenticated = match auth.finish(challenge, &response.res_star) {
            Ok(a) => a,
            Err(e) => {
                let _ = self
                    .workflow
                    .authentication_verified(attempt, VerifiedOutcome::Failure);
                return Err(Error::Authentication(e));
            }
        };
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
                additional_security_info: None,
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
            self.security = Some(security);
            self.authenticated_supi = Some(authenticated.supi().clone());
            Ok(protected)
        })();
        if result.is_err() {
            let _ = self.workflow.abort(attempt);
            self.security = None;
            self.authenticated_supi = None;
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
        let plaintext = Zeroizing::new(
            security
                .unprotect_security_mode_complete(packet)
                .map_err(Error::Security)?,
        );
        let result = (|| {
            let Message::SecurityModeComplete(complete) =
                nas::decode(&plaintext).map_err(Error::NasCodec)?
            else {
                return Err(Error::UnexpectedMessage);
            };
            // This profile did not request IMEISV nor original NAS retransmission.
            if complete.imeisv.is_some() || complete.nas_message_container.is_some() {
                return Err(Error::UnsupportedRegistration);
            }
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
            Ok(protected)
        })();
        if result.is_err() {
            let _ = self.workflow.abort(attempt);
            self.security = None;
            self.authenticated_supi = None;
        }
        result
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
        let plaintext = Zeroizing::new(security.unprotect(packet).map_err(Error::Security)?);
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

    fn setup(caps: &[u8]) -> (AuthService, Vec<u8>, RegistrationAccept, String) {
        let plmn = Plmn::new("999", "70").unwrap();
        let snn = plmn.serving_network_name();
        let suci = Suci::new_null(plmn.clone(), "0", "1234567890").unwrap();
        let supi = suci.resolve_null().unwrap();
        let mut auth = AuthService::new(1, 1, true);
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
        let complete = nas::encode(&Message::SecurityModeComplete(
            SecurityModeComplete::default(),
        ))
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
}
