#![forbid(unsafe_code)]
//! Single synthetic attach transaction, inspired by TS 23.401 section 5.3.2.1.
//! No live wire adapter, crypto, HSS/SGW, timer service or UE registration.
//! Events represent trusted laboratory fixtures, not received NAS messages.

use icell_eps_nas::AttachRequest;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Authentication,
    NasSecurity,
    Subscription,
    SessionCreation,
    AccessCompletion {
        radio_ready: bool,
        ue_complete: bool,
    },
    BearerModification,
    LabComplete,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    AuthenticationVerified,
    SecurityEstablished,
    SubscriptionAuthorized,
    SessionCreated,
    RadioContextReady,
    UeAttachComplete,
    BearerModified,
    Denied,
    Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    VerifyAuthentication,
    EstablishSecurity,
    CheckSubscription,
    CreateSession,
    RequestInitialContextAndAttachAccept,
    WaitForOtherCompletion,
    ModifyBearer,
    LabComplete,
    Reject { release_session: bool },
    IgnoreTerminalEvent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    Framing(icell_eps_nas::Error),
    UnsupportedAttachProfile,
}

pub struct AttachLab {
    phase: Phase,
    session_created: bool,
    authentication_only: bool,
}

impl AttachLab {
    /// Only the narrow ordinary initial attach shape enters the synthetic flow.
    /// An admitted frame has not authenticated any subscriber.
    pub fn start(packet: &[u8]) -> Result<(Self, Action), StartError> {
        let req = AttachRequest::decode(packet).map_err(StartError::Framing)?;
        // No optional IEs or combined/emergency attach accepted here. No actual ESM parsing.
        if req.attach_type != 1
            || !req.optional_ies.is_empty()
            || req.esm_container.len() != 4
            || req.esm_container[0] != 0x02
            || !(1..=254).contains(&req.esm_container[1])
            || req.esm_container[2] != 0xd0
        {
            return Err(StartError::UnsupportedAttachProfile);
        }
        Ok((
            Self {
                phase: Phase::Authentication,
                session_created: false,
                authentication_only: false,
            },
            Action::VerifyAuthentication,
        ))
    }

    /// Permit an ordinary initial IPv4 PDN envelope through authentication only.
    /// Extra ESM or EMM IEs are not authorization; this path cannot create a session.
    pub fn start_authentication_only(packet: &[u8]) -> Result<(Self, Action), StartError> {
        let req = AttachRequest::decode(packet).map_err(StartError::Framing)?;
        let e = req.esm_container;
        if req.attach_type != 1
            || req.nas_ksi != 7
            || e.len() < 4
            || e[0] != 0x02
            || !(1..=254).contains(&e[1])
            || e[2] != 0xd0
            || e[3] != 0x11
        {
            return Err(StartError::UnsupportedAttachProfile);
        }
        Ok((
            Self {
                phase: Phase::Authentication,
                session_created: false,
                authentication_only: true,
            },
            Action::VerifyAuthentication,
        ))
    }

    /// Caller has fully decoded the ordinary IPv4 PDN request and is
    /// proceeding through separate actual subscription/session authorization.
    pub fn start_validated_initial(packet: &[u8]) -> Result<(Self, Action), StartError> {
        let (mut state, action) = Self::start_authentication_only(packet)?;
        state.authentication_only = false;
        Ok((state, action))
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }

    fn reject(&mut self) -> Action {
        let release_session = self.session_created;
        self.phase = Phase::Rejected;
        self.session_created = false;
        Action::Reject { release_session }
    }

    /// Events must come from a trusted test harness; no public network listener exists.
    /// Out-of-order or negative events fail closed. Completion is terminal.
    pub fn advance(&mut self, event: Event) -> Action {
        if matches!(self.phase, Phase::LabComplete | Phase::Rejected) {
            return Action::IgnoreTerminalEvent;
        }
        let (next, action) = match (self.phase, event) {
            (Phase::Authentication, Event::AuthenticationVerified) => {
                (Phase::NasSecurity, Action::EstablishSecurity)
            }
            (Phase::NasSecurity, Event::SecurityEstablished) => {
                (Phase::Subscription, Action::CheckSubscription)
            }
            (Phase::Subscription, Event::SubscriptionAuthorized) if !self.authentication_only => {
                (Phase::SessionCreation, Action::CreateSession)
            }
            (Phase::SessionCreation, Event::SessionCreated) => {
                self.session_created = true;
                (
                    Phase::AccessCompletion {
                        radio_ready: false,
                        ue_complete: false,
                    },
                    Action::RequestInitialContextAndAttachAccept,
                )
            }
            (
                Phase::AccessCompletion {
                    radio_ready: false,
                    ue_complete,
                },
                Event::RadioContextReady,
            ) => {
                if ue_complete {
                    (Phase::BearerModification, Action::ModifyBearer)
                } else {
                    (
                        Phase::AccessCompletion {
                            radio_ready: true,
                            ue_complete: false,
                        },
                        Action::WaitForOtherCompletion,
                    )
                }
            }
            (
                Phase::AccessCompletion {
                    radio_ready,
                    ue_complete: false,
                },
                Event::UeAttachComplete,
            ) => {
                if radio_ready {
                    (Phase::BearerModification, Action::ModifyBearer)
                } else {
                    (
                        Phase::AccessCompletion {
                            radio_ready: false,
                            ue_complete: true,
                        },
                        Action::WaitForOtherCompletion,
                    )
                }
            }
            (Phase::BearerModification, Event::BearerModified) => {
                (Phase::LabComplete, Action::LabComplete)
            }
            _ => return self.reject(),
        };
        self.phase = next;
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FRAME: &[u8] = &[
        0x07, 0x41, 0x71, 4, 0, 0, 0, 0, 2, 0, 0, 0, 4, 0x02, 1, 0xd0, 0x11,
    ];
    fn started() -> AttachLab {
        let (lab, action) = AttachLab::start(FRAME).unwrap();
        assert_eq!(action, Action::VerifyAuthentication);
        lab
    }
    fn needs_access() -> AttachLab {
        let mut lab = started();
        assert_eq!(
            lab.advance(Event::AuthenticationVerified),
            Action::EstablishSecurity
        );
        assert_eq!(
            lab.advance(Event::SecurityEstablished),
            Action::CheckSubscription
        );
        assert_eq!(
            lab.advance(Event::SubscriptionAuthorized),
            Action::CreateSession
        );
        assert_eq!(
            lab.advance(Event::SessionCreated),
            Action::RequestInitialContextAndAttachAccept
        );
        lab
    }
    #[test]
    fn both_valid_access_completion_orders() {
        for (first, second) in [
            (Event::RadioContextReady, Event::UeAttachComplete),
            (Event::UeAttachComplete, Event::RadioContextReady),
        ] {
            let mut lab = needs_access();
            assert_eq!(lab.advance(first), Action::WaitForOtherCompletion);
            assert_eq!(lab.advance(second), Action::ModifyBearer);
            assert_eq!(lab.advance(Event::BearerModified), Action::LabComplete);
            assert_eq!(lab.phase(), Phase::LabComplete);
            assert_eq!(lab.advance(Event::Timeout), Action::IgnoreTerminalEvent);
        }
    }
    #[test]
    fn cannot_skip_security() {
        let mut lab = started();
        assert_eq!(
            lab.advance(Event::SessionCreated),
            Action::Reject {
                release_session: false
            }
        );
        assert_eq!(
            lab.advance(Event::AuthenticationVerified),
            Action::IgnoreTerminalEvent
        );
        assert_eq!(lab.phase(), Phase::Rejected);
    }
    #[test]
    fn denial_and_timeout_fail_closed_after_allocation() {
        for event in [Event::Denied, Event::Timeout] {
            let mut lab = needs_access();
            assert_eq!(
                lab.advance(event),
                Action::Reject {
                    release_session: true
                }
            );
            assert_eq!(
                lab.advance(Event::UeAttachComplete),
                Action::IgnoreTerminalEvent
            );
        }
    }
    #[test]
    fn duplicate_event_fails_closed() {
        let mut lab = needs_access();
        assert_eq!(
            lab.advance(Event::RadioContextReady),
            Action::WaitForOtherCompletion
        );
        assert_eq!(
            lab.advance(Event::RadioContextReady),
            Action::Reject {
                release_session: true
            }
        );
    }
    #[test]
    fn unsupported_attach_profile_rejected() {
        for i in [0, 1, 2, 13, 14, 15] {
            let mut p = FRAME.to_vec();
            p[i] = 0xff;
            assert!(AttachLab::start(&p).is_err());
        }
        let mut p = FRAME.to_vec();
        p.push(0xff);
        assert!(AttachLab::start(&p).is_err());
    }
    #[test]
    fn early_timeout_and_denial_allocate_nothing() {
        for event in [Event::Denied, Event::Timeout] {
            assert_eq!(
                started().advance(event),
                Action::Reject {
                    release_session: false
                }
            );
        }
    }
}
