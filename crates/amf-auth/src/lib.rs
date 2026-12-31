#![forbid(unsafe_code)]
//! Local 5G registration/authentication integration, no RAN, RF or SBI.
//! Stops after authenticating and requesting the NAS security-mode procedure.
//! Live NAS protection, Security Mode and Registration Complete adapters are not yet implemented.

use icell_amf_state::{Action, AttemptId, RegistrationMachine, State, VerifiedOutcome};
use icell_auth::{AuthService, Authenticated, Challenge, ChallengeId};
use icell_identity::MobileIdentity;
use icell_nas_header::registration::RegistrationRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Nas(icell_nas_header::registration::Error),
    Identity(icell_identity::Error),
    ContextLookupRequired,
    State(icell_amf_state::Error),
    Authentication(icell_auth::Error),
    UnexpectedEvent,
}

/// Each instance corresponds to one lab access context. Challenge and registration
/// attempt are linked internally, rather than trusting IDs from a packet.
#[derive(Default)]
pub struct Session {
    workflow: RegistrationMachine,
    pending: Option<(AttemptId, ChallengeId)>,
    authenticated: Option<Authenticated>,
}
impl Session {
    pub fn state(&self) -> State {
        self.workflow.state()
    }

    pub fn begin(
        &mut self,
        auth: &mut AuthService,
        packet: &[u8],
        network: &str,
    ) -> Result<Challenge, Error> {
        let req = RegistrationRequest::decode(packet).map_err(Error::Nas)?;
        let identity = MobileIdentity::decode(req.mobile_identity()).map_err(Error::Identity)?;
        let MobileIdentity::Suci(suci) = identity else {
            return Err(Error::ContextLookupRequired);
        };
        let Action::BeginPrimaryAuthentication(attempt) =
            self.workflow.begin(req).map_err(Error::State)?
        else {
            return Err(Error::UnexpectedEvent);
        };
        match auth.begin(&suci, network) {
            Ok(challenge) => {
                self.pending = Some((attempt, challenge.id));
                Ok(challenge)
            }
            Err(error) => {
                self.workflow.abort(attempt).map_err(Error::State)?;
                Err(Error::Authentication(error))
            }
        }
    }

    /// Consume the pending challenge once. A response alone does not authorize
    /// sending Registration Accept: NAS security still has to be established.
    pub fn answer(&mut self, auth: &mut AuthService, res_star: &[u8; 16]) -> Result<Action, Error> {
        let (attempt, challenge_id) = self.pending.take().ok_or(Error::UnexpectedEvent)?;
        match auth.finish(challenge_id, res_star) {
            Ok(result) => {
                let action = self
                    .workflow
                    .authentication_verified(attempt, VerifiedOutcome::Success)
                    .map_err(Error::State)?;
                self.authenticated = Some(result);
                Ok(action)
            }
            Err(error) => {
                self.workflow
                    .authentication_verified(attempt, VerifiedOutcome::Failure)
                    .map_err(Error::State)?;
                Err(Error::Authentication(error))
            }
        }
    }

    pub fn cancel(&mut self, auth: &mut AuthService) -> Result<Action, Error> {
        let attempt = match self.workflow.state() {
            State::AwaitingAuthentication(id)
            | State::AwaitingSecurityMode(id)
            | State::AwaitingRegistrationComplete(id) => id,
            _ => return Err(Error::UnexpectedEvent),
        };
        if let Some((_, id)) = self.pending.take() {
            auth.cancel(id);
        }
        self.authenticated = None;
        self.workflow.abort(attempt).map_err(Error::State)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icell_aka::{autn, derive_5g, milenage};
    use icell_auth::Subscriber;
    use icell_identity::{Plmn, Suci};
    use icell_nas_header::registration::{KeySetId, RegistrationKind, RegistrationType};

    const KEY: [u8; 16] = [0x11; 16];
    const OPC: [u8; 16] = [0x22; 16];
    const SNN: &str = "5G:mnc070.mcc999.3gppnetwork.org";
    const SQN: [u8; 6] = [0, 0, 0, 0, 0, 1];
    const AMF: [u8; 2] = [0x80, 0];

    fn setup() -> (AuthService, Vec<u8>) {
        let suci = Suci::new_null(Plmn::new("999", "70").unwrap(), "0", "1234567890").unwrap();
        let mut auth = AuthService::new(1, 1, true);
        auth.provision(
            Subscriber::new(suci.resolve_null().unwrap(), KEY, OPC, 1, vec![SNN.into()]).unwrap(),
        )
        .unwrap();
        let value = suci.encode();
        let frame = RegistrationRequest::new(
            RegistrationType::new(RegistrationKind::Initial, false),
            KeySetId::NO_KEY,
            &value,
            &[],
        )
        .unwrap()
        .encode();
        (auth, frame)
    }

    #[test]
    fn synthetic_ue_authenticates_then_stops_at_security_mode() {
        let (mut auth, frame) = setup();
        let mut amf = Session::default();
        let c = amf.begin(&mut auth, &frame, SNN).unwrap();
        // Synthetic UE independently derives expected AUTN and RES* from its test key.
        let m = milenage(&KEY, &OPC, &c.rand, &SQN, &AMF);
        assert_eq!(autn(&SQN, &AMF, &m), c.autn);
        let ue_keys = derive_5g(&m, &c.rand, &SQN, SNN).unwrap();
        assert_eq!(ue_keys.hxres_star, c.hxres_star);
        assert!(matches!(
            amf.answer(&mut auth, &ue_keys.xres_star),
            Ok(Action::StartNasSecurityMode(_))
        ));
        assert!(matches!(amf.state(), State::AwaitingSecurityMode(_)));
        assert_eq!(
            amf.answer(&mut auth, &ue_keys.xres_star),
            Err(Error::UnexpectedEvent)
        );
    }

    #[test]
    fn wrong_response_aborts_and_cannot_register() {
        let (mut auth, frame) = setup();
        let mut amf = Session::default();
        let c = amf.begin(&mut auth, &frame, SNN).unwrap();
        let m = milenage(&KEY, &OPC, &c.rand, &SQN, &AMF);
        let mut wrong = derive_5g(&m, &c.rand, &SQN, SNN).unwrap().xres_star;
        wrong[0] ^= 1;
        assert_eq!(
            amf.answer(&mut auth, &wrong),
            Err(Error::Authentication(
                icell_auth::Error::AuthenticationFailed
            ))
        );
        assert_eq!(amf.state(), State::Deregistered);
    }

    #[test]
    fn malformed_identity_never_starts_authentication() {
        let (mut auth, mut frame) = setup();
        frame[6] = 0xff;
        let mut amf = Session::default();
        assert!(matches!(
            amf.begin(&mut auth, &frame, SNN),
            Err(Error::Identity(_))
        ));
        assert_eq!(amf.state(), State::Deregistered);
    }
}
