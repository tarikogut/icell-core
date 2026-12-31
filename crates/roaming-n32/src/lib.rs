//! Authorized outgoing N32-c lab capability exchange. The trusted local
//! application binds tenant and subscriber roaming context before calling.
//! No N32-f forwarding or production roaming.
#![forbid(unsafe_code)]
use icell_roaming_policy::{Decision, Direction, Plmn, Registry, Request, Service};
use icell_sepp_lab::{Endpoint, Peer, PlmnId, SecNegotiateRspData, TlsMaterial};
use rustls::pki_types::CertificateDer;
use std::{collections::HashMap, net::SocketAddr};

const MAX_IDENTITIES: usize = 256;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfiguration,
    DuplicateConfiguration,
    NotN32,
    Policy(icell_roaming_policy::Error),
    MissingLocalIdentity,
    MissingPartnerIdentity,
    Sepp(icell_sepp_lab::Error),
}
impl From<icell_roaming_policy::Error> for Error {
    fn from(e: icell_roaming_policy::Error) -> Self {
        Self::Policy(e)
    }
}
impl From<icell_sepp_lab::Error> for Error {
    fn from(e: icell_sepp_lab::Error) -> Self {
        Self::Sepp(e)
    }
}
/// Trusted local profile and TLS credential. No Debug on private key data.
pub struct LocalProfile {
    pub tenant: String,
    pub plmn: Plmn,
    pub fqdn: String,
    pub tls: TlsMaterial,
}
/// Trusted remote profile keyed by exact realm and PLMN. Caller provisions
/// these pins, names and sockets out of band, not from the request.
pub struct PartnerProfile {
    pub realm: String,
    pub plmn: Plmn,
    pub fqdn: String,
    pub address: SocketAddr,
    pub leaf: CertificateDer<'static>,
}
pub struct Negotiated {
    pub decision: Decision,
    pub response: SecNegotiateRspData,
}
pub struct Lab {
    registry: Registry,
    local: HashMap<(String, Plmn), LocalProfile>,
    partners: HashMap<(String, Plmn), PartnerProfile>,
}
fn test_plmn(plmn: &Plmn) -> bool {
    matches!(plmn.mcc(), "001" | "999")
}
fn test_name(s: &str) -> bool {
    s.ends_with(".test")
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn test_realm(s: &str) -> bool {
    (s.ends_with(".invalid") || s.ends_with(".test"))
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn endpoint(name: &str, p: &Plmn) -> Result<Endpoint, Error> {
    Ok(Endpoint::new(
        name.into(),
        vec![PlmnId {
            mcc: p.mcc().into(),
            mnc: p.mnc().into(),
        }],
    )?)
}
impl Lab {
    pub fn new(
        registry: Registry,
        local: Vec<LocalProfile>,
        partners: Vec<PartnerProfile>,
    ) -> Result<Self, Error> {
        if local.is_empty() || local.len() > MAX_IDENTITIES || partners.len() > MAX_IDENTITIES {
            return Err(Error::InvalidConfiguration);
        }
        let mut identities = HashMap::new();
        for profile in local {
            if profile.tenant.is_empty()
                || profile.tenant.len() > 64
                || !test_plmn(&profile.plmn)
                || !test_name(&profile.fqdn)
                || profile.tls.chain.is_empty()
                || profile.tls.chain.len() > 4
                || profile
                    .tls
                    .chain
                    .iter()
                    .any(|c| c.is_empty() || c.len() > 16 * 1024)
            {
                return Err(Error::InvalidConfiguration);
            }
            if identities
                .insert((profile.tenant.clone(), profile.plmn.clone()), profile)
                .is_some()
            {
                return Err(Error::DuplicateConfiguration);
            }
        }
        let mut remotes = HashMap::new();
        for profile in partners {
            if !test_plmn(&profile.plmn)
                || !test_realm(&profile.realm)
                || !test_name(&profile.fqdn)
                || !profile.address.ip().is_loopback()
                || profile.address.port() == 0
                || profile.leaf.is_empty()
                || profile.leaf.len() > 16 * 1024
            {
                return Err(Error::InvalidConfiguration);
            }
            if remotes
                .insert((profile.realm.clone(), profile.plmn.clone()), profile)
                .is_some()
            {
                return Err(Error::DuplicateConfiguration);
            }
        }
        Ok(Self {
            registry,
            local: identities,
            partners: remotes,
        })
    }
    fn authorized_profiles(
        &self,
        request: &Request<'_>,
    ) -> Result<(Decision, &LocalProfile, &PartnerProfile), Error> {
        if request.service != Service::N32 {
            return Err(Error::NotN32);
        }
        let decision = self.registry.authorize(request)?;
        let local_plmn = match decision.direction {
            Direction::Inbound => &request.visited,
            Direction::Outbound => &request.home,
        };
        let local = self
            .local
            .get(&(decision.tenant.clone(), local_plmn.clone()))
            .ok_or(Error::MissingLocalIdentity)?;
        let remote = self
            .partners
            .get(&(
                decision.partner_realm.clone(),
                decision.partner_plmn.clone(),
            ))
            .ok_or(Error::MissingPartnerIdentity)?;
        Ok((decision, local, remote))
    }
    /// Check exact policy and trusted profile mapping without networking or
    /// parsing certificate chains. Cryptographic verification occurs on exchange.
    pub fn check(&self, request: &Request<'_>) -> Result<Decision, Error> {
        let (decision, _, _) = self.authorized_profiles(request)?;
        Ok(decision)
    }
    /// Validate policy before constructing SEPP endpoints or opening a socket.
    pub async fn exchange(&self, request: &Request<'_>) -> Result<Negotiated, Error> {
        let (decision, local, remote) = self.authorized_profiles(request)?;
        let local_endpoint = endpoint(&local.fqdn, &local.plmn)?;
        let peer = Peer::new(endpoint(&remote.fqdn, &remote.plmn)?, remote.leaf.clone())?;
        let tls = TlsMaterial {
            ca: local.tls.ca.clone(),
            chain: local.tls.chain.clone(),
            key: local.tls.key.clone_key(),
        };
        let response =
            icell_sepp_lab::exchange(remote.address, &local_endpoint, &peer, tls).await?;
        Ok(Negotiated { decision, response })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use icell_roaming_policy::Breakout;
    use icell_sepp_lab::SecurityCapability;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::{
        net::TcpListener,
        time::{timeout, Duration},
    };

    struct Ca {
        cert: Certificate,
        key: KeyPair,
    }
    fn ca() -> Ca {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        Ca { cert, key }
    }
    fn leaf(c: &Ca, name: &str, usage: ExtendedKeyUsagePurpose) -> TlsMaterial {
        let mut p = CertificateParams::new(vec![name.into()]).unwrap();
        p.extended_key_usages = vec![usage];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &c.cert, &c.key).unwrap();
        TlsMaterial {
            ca: c.cert.der().clone(),
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
    }
    fn p(mcc: &str, mnc: &str) -> Plmn {
        Plmn::new(mcc, mnc).unwrap()
    }
    fn req<'a>() -> Request<'a> {
        Request {
            tenant: "host-mvno-a",
            direction: Direction::Outbound,
            home: p("001", "01"),
            visited: p("999", "01"),
            partner_realm: "partner-one.lab.invalid",
            service: Service::N32,
        }
    }
    fn policy() -> Registry {
        Registry::from_json(include_str!("../../roaming-policy/sample.json")).unwrap()
    }
    #[tokio::test]
    async fn authorized_mtls_and_denied_before_socket() {
        let ca = ca();
        let a = leaf(&ca, "tenant-a.test", ExtendedKeyUsagePurpose::ClientAuth);
        let b = leaf(&ca, "tenant-b.test", ExtendedKeyUsagePurpose::ClientAuth);
        let remote = leaf(&ca, "peer-one.test", ExtendedKeyUsagePurpose::ServerAuth);
        let other = leaf(&ca, "peer-two.test", ExtendedKeyUsagePurpose::ServerAuth);
        let server_endpoint = endpoint("peer-one.test", &p("999", "01")).unwrap();
        let client_peer = Peer::new(
            endpoint("tenant-a.test", &p("001", "01")).unwrap(),
            a.chain[0].clone(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = vec![
            LocalProfile {
                tenant: "host-mvno-a".into(),
                plmn: p("001", "01"),
                fqdn: "tenant-a.test".into(),
                tls: a,
            },
            LocalProfile {
                tenant: "host-mvno-b".into(),
                plmn: p("001", "01"),
                fqdn: "tenant-b.test".into(),
                tls: b,
            },
        ];
        let partners = vec![
            PartnerProfile {
                realm: "partner-one.lab.invalid".into(),
                plmn: p("999", "01"),
                fqdn: "peer-one.test".into(),
                address: listener.local_addr().unwrap(),
                leaf: remote.chain[0].clone(),
            },
            PartnerProfile {
                realm: "partner-two.lab.invalid".into(),
                plmn: p("999", "001"),
                fqdn: "peer-two.test".into(),
                address: other_listener.local_addr().unwrap(),
                leaf: other.chain[0].clone(),
            },
        ];
        let lab = Lab::new(policy(), local, partners).unwrap();
        let mut denied = req();
        denied.tenant = "host-mvno-b";
        assert!(matches!(
            lab.exchange(&denied).await,
            Err(Error::Policy(icell_roaming_policy::Error::NoAgreement))
        ));
        // No server task is listening for accepts yet: rejection must not have
        // queued even a TCP connection for the disallowed tenant.
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
        denied.tenant = "host-mvno-a";
        denied.visited = p("999", "001");
        denied.partner_realm = "partner-two.lab.invalid";
        assert!(matches!(
            lab.exchange(&denied).await,
            Err(Error::Policy(icell_roaming_policy::Error::NoAgreement))
        ));
        assert!(timeout(Duration::from_millis(30), other_listener.accept())
            .await
            .is_err());
        denied = req();
        denied.service = Service::S6a;
        assert!(matches!(lab.exchange(&denied).await, Err(Error::NotN32)));
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());

        let server = tokio::spawn(icell_sepp_lab::serve(
            listener,
            server_endpoint,
            client_peer,
            remote,
        ));
        let result = lab.exchange(&req()).await.unwrap();
        assert_eq!(result.decision.breakout, Breakout::HomeRouted);
        assert_eq!(result.decision.partner_plmn, p("999", "01"));
        assert_eq!(result.response.sender, "peer-one.test");
        assert_eq!(
            result.response.selected_sec_capability,
            SecurityCapability::Tls
        );
        server.abort();
        let _ = server.await;
    }
    #[test]
    fn reject_production_peer_or_duplicate_config() {
        let ca = ca();
        let local = || LocalProfile {
            tenant: "host-mvno-a".into(),
            plmn: p("001", "01"),
            fqdn: "tenant-a.test".into(),
            tls: leaf(&ca, "tenant-a.test", ExtendedKeyUsagePurpose::ClientAuth),
        };
        let remote = leaf(&ca, "peer-one.test", ExtendedKeyUsagePurpose::ServerAuth);
        let partner = PartnerProfile {
            realm: "partner-one.lab.invalid".into(),
            plmn: p("999", "01"),
            fqdn: "peer-one.test".into(),
            address: "192.0.2.1:443".parse().unwrap(),
            leaf: remote.chain[0].clone(),
        };
        assert!(matches!(
            Lab::new(policy(), vec![local()], vec![partner]),
            Err(Error::InvalidConfiguration)
        ));
        assert!(matches!(
            Lab::new(policy(), vec![local(), local()], vec![]),
            Err(Error::DuplicateConfiguration)
        ));
    }
}
