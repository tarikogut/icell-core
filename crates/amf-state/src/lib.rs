#![forbid(unsafe_code)]
//! Initial registration control-flow scaffold (TS 23.502 §4.2.2.2.2,
//! TS 24.501 §5.5.1). No network transport or authentication is implemented.
//! Events labelled verified must come only from future trusted authentication
//! and NAS security adapters, never from untrusted packet fields directly.

use icell_nas_header::registration::{RegistrationKind, RegistrationRequest};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Deregistered,
    AwaitingAuthentication(AttemptId),
    AwaitingSecurityMode(AttemptId),
    AwaitingRegistrationComplete(AttemptId),
    Registered(AttemptId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    BeginPrimaryAuthentication(AttemptId),
    StartNasSecurityMode(AttemptId),
    SendProtectedRegistrationAccept(AttemptId),
    RegistrationComplete(AttemptId),
    Abort(AttemptId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedOutcome {
    Success,
    Failure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Busy,
    UnsupportedRegistrationKind,
    ExistingSecurityContextUnsupported,
    AttemptIdExhausted,
    UnexpectedEvent,
    StaleAttempt,
}

/// One UE access-context, with a monotonic attempt ID to reject late events.
/// The owner must allocate a separate machine per UE context, apply resource
/// limits and timeout policy, and verify authentication and NAS protection.
#[derive(Debug)]
pub struct RegistrationMachine {
    state: State,
    next_attempt: u64,
}

impl Default for RegistrationMachine {
    fn default() -> Self {
        Self {
            state: State::Deregistered,
            next_attempt: 1,
        }
    }
}

impl RegistrationMachine {
    pub fn state(&self) -> State {
        self.state
    }

    /// Accept only fresh initial registration in this milestone.
    /// A valid-looking request does not authenticate the subscriber.
    pub fn begin(&mut self, req: RegistrationRequest<'_>) -> Result<Action, Error> {
        if self.state != State::Deregistered {
            return Err(Error::Busy);
        }
        if req.registration_type.kind() != RegistrationKind::Initial {
            return Err(Error::UnsupportedRegistrationKind);
        }
        if req.key_set.identifier().is_some() {
            return Err(Error::ExistingSecurityContextUnsupported);
        }
        let id = AttemptId(self.next_attempt);
        self.next_attempt = self
            .next_attempt
            .checked_add(1)
            .ok_or(Error::AttemptIdExhausted)?;
        self.state = State::AwaitingAuthentication(id);
        Ok(Action::BeginPrimaryAuthentication(id))
    }

    /// Trusted AUSF outcome correlated to the current access attempt.
    pub fn authentication_verified(
        &mut self,
        id: AttemptId,
        result: VerifiedOutcome,
    ) -> Result<Action, Error> {
        self.require(State::AwaitingAuthentication(id), id)?;
        match result {
            VerifiedOutcome::Success => {
                self.state = State::AwaitingSecurityMode(id);
                Ok(Action::StartNasSecurityMode(id))
            }
            VerifiedOutcome::Failure => Ok(self.abort_current(id)),
        }
    }

    /// Trusted NAS security adapter outcome after checking the security-mode
    /// exchange; a packet claiming success is not sufficient.
    pub fn security_mode_verified(
        &mut self,
        id: AttemptId,
        result: VerifiedOutcome,
    ) -> Result<Action, Error> {
        self.require(State::AwaitingSecurityMode(id), id)?;
        match result {
            VerifiedOutcome::Success => {
                self.state = State::AwaitingRegistrationComplete(id);
                Ok(Action::SendProtectedRegistrationAccept(id))
            }
            VerifiedOutcome::Failure => Ok(self.abort_current(id)),
        }
    }

    /// Only an integrity-verified and procedure-correlated Registration Complete
    /// may finish the initial registration. The future adapter is mandatory.
    pub fn registration_complete_verified(&mut self, id: AttemptId) -> Result<Action, Error> {
        self.require(State::AwaitingRegistrationComplete(id), id)?;
        self.state = State::Registered(id);
        Ok(Action::RegistrationComplete(id))
    }

    /// Owner-driven expiry or cancellation. No stale event can revive the attempt.
    pub fn abort(&mut self, id: AttemptId) -> Result<Action, Error> {
        match self.state {
            State::AwaitingAuthentication(current)
            | State::AwaitingSecurityMode(current)
            | State::AwaitingRegistrationComplete(current)
                if current == id =>
            {
                Ok(self.abort_current(id))
            }
            State::AwaitingAuthentication(_)
            | State::AwaitingSecurityMode(_)
            | State::AwaitingRegistrationComplete(_) => Err(Error::StaleAttempt),
            _ => Err(Error::UnexpectedEvent),
        }
    }

    fn abort_current(&mut self, id: AttemptId) -> Action {
        self.state = State::Deregistered;
        Action::Abort(id)
    }

    fn require(&self, required: State, id: AttemptId) -> Result<(), Error> {
        if self.state == required {
            return Ok(());
        }
        match self.state {
            State::AwaitingAuthentication(current)
            | State::AwaitingSecurityMode(current)
            | State::AwaitingRegistrationComplete(current)
            | State::Registered(current)
                if current != id =>
            {
                Err(Error::StaleAttempt)
            }
            _ => Err(Error::UnexpectedEvent),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: &[u8] = &[0x7e, 0, 0x41, 0x71, 0, 4, 1, 2, 3, 4];

    fn enter(machine: &mut RegistrationMachine) -> AttemptId {
        let req = RegistrationRequest::decode(INITIAL).unwrap();
        let Action::BeginPrimaryAuthentication(id) = machine.begin(req).unwrap() else {
            panic!("expected auth");
        };
        id
    }

    #[test]
    fn successful_initial_registration_requires_all_trusted_events() {
        let mut machine = RegistrationMachine::default();
        let id = enter(&mut machine);
        assert_eq!(machine.state(), State::AwaitingAuthentication(id));
        assert_eq!(
            machine.authentication_verified(id, VerifiedOutcome::Success),
            Ok(Action::StartNasSecurityMode(id))
        );
        assert_eq!(
            machine.security_mode_verified(id, VerifiedOutcome::Success),
            Ok(Action::SendProtectedRegistrationAccept(id))
        );
        assert_eq!(
            machine.registration_complete_verified(id),
            Ok(Action::RegistrationComplete(id))
        );
        assert_eq!(machine.state(), State::Registered(id));
    }

    #[test]
    fn cannot_complete_before_authentication_or_security() {
        let mut machine = RegistrationMachine::default();
        let id = enter(&mut machine);
        assert_eq!(
            machine.registration_complete_verified(id),
            Err(Error::UnexpectedEvent)
        );
        assert_eq!(
            machine.security_mode_verified(id, VerifiedOutcome::Success),
            Err(Error::UnexpectedEvent)
        );
        assert_eq!(machine.state(), State::AwaitingAuthentication(id));
        machine
            .authentication_verified(id, VerifiedOutcome::Success)
            .unwrap();
        assert_eq!(
            machine.registration_complete_verified(id),
            Err(Error::UnexpectedEvent)
        );
    }

    #[test]
    fn failed_authentication_and_late_event_do_not_register() {
        let mut machine = RegistrationMachine::default();
        let first = enter(&mut machine);
        assert_eq!(
            machine.authentication_verified(first, VerifiedOutcome::Failure),
            Ok(Action::Abort(first))
        );
        assert_eq!(machine.state(), State::Deregistered);
        let second = enter(&mut machine);
        assert_ne!(first, second);
        assert_eq!(
            machine.authentication_verified(first, VerifiedOutcome::Success),
            Err(Error::StaleAttempt)
        );
        assert_eq!(machine.state(), State::AwaitingAuthentication(second));
    }

    #[test]
    fn failed_security_mode_aborts() {
        let mut machine = RegistrationMachine::default();
        let id = enter(&mut machine);
        machine
            .authentication_verified(id, VerifiedOutcome::Success)
            .unwrap();
        assert_eq!(
            machine.security_mode_verified(id, VerifiedOutcome::Failure),
            Ok(Action::Abort(id))
        );
        assert_eq!(
            machine.registration_complete_verified(id),
            Err(Error::UnexpectedEvent)
        );
        assert_eq!(machine.state(), State::Deregistered);
    }

    #[test]
    fn owner_cancellation_invalidates_old_attempt() {
        let mut machine = RegistrationMachine::default();
        let id = enter(&mut machine);
        assert_eq!(machine.abort(id), Ok(Action::Abort(id)));
        let retry = enter(&mut machine);
        assert_eq!(machine.abort(id), Err(Error::StaleAttempt));
        assert_eq!(machine.state(), State::AwaitingAuthentication(retry));
    }

    #[test]
    fn rejects_other_registration_types_contexts_and_duplicate_attempt() {
        let mut machine = RegistrationMachine::default();
        for (flags, error) in [
            (0x72, Error::UnsupportedRegistrationKind),
            (0x01, Error::ExistingSecurityContextUnsupported),
        ] {
            let mut frame = INITIAL.to_vec();
            frame[3] = flags;
            let req = RegistrationRequest::decode(&frame).unwrap();
            assert_eq!(machine.begin(req), Err(error));
            assert_eq!(machine.state(), State::Deregistered);
        }
        let id = enter(&mut machine);
        assert_eq!(
            machine.begin(RegistrationRequest::decode(INITIAL).unwrap()),
            Err(Error::Busy)
        );
        assert_eq!(machine.state(), State::AwaitingAuthentication(id));
    }
}
