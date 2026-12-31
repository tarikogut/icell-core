//! Synthetic independent UERANSIM integration profile, explicit test secrets only.
use icell_hss_diameter::{Backend, BackendError, EpsVector, ImsVector, Profile};
use icell_ims_service::{dn::Adapter, Config, Error, Subscriber};
use std::{cell::Cell, net::Ipv4Addr};
use zeroize::Zeroizing;
struct Hss {
    k: Zeroizing<[u8; 16]>,
    opc: Zeroizing<[u8; 16]>,
    sqn: Cell<u64>,
}
impl Hss {
    fn profile(
        private: &str,
        public: &str,
        scscf: Option<String>,
    ) -> Result<Profile, BackendError> {
        if !matches!(
            (private, public),
            ("alice@ims.invalid", "sip:alice@ims.invalid")
                | ("bob@ims.invalid", "sip:bob@ims.invalid")
        ) {
            return Err(BackendError::Denied);
        }
        Ok(Profile {
            apn: "ims".into(),
            ambr_up: 1000,
            ambr_down: 1000,
            private: private.into(),
            public: public.into(),
            scscf,
        })
    }
}
impl Backend for Hss {
    async fn eps_vector(&self, _: &str, _: &str, _: &str) -> Result<EpsVector, BackendError> {
        Err(BackendError::Denied)
    }
    async fn update_location(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Profile, BackendError> {
        Err(BackendError::Denied)
    }
    async fn ims_lookup(&self, p: &str, u: &str) -> Result<Profile, BackendError> {
        Self::profile(p, u, None)
    }
    async fn ims_vector(&self, p: &str, u: &str) -> Result<ImsVector, BackendError> {
        Self::profile(p, u, None)?;
        let s = self
            .sqn
            .get()
            .checked_add(1)
            .filter(|s| *s < (1u64 << 48))
            .ok_or(BackendError::Denied)?;
        let seq = s.to_be_bytes()[2..]
            .try_into()
            .map_err(|_| BackendError::Denied)?;
        let mut rand = [0; 16];
        getrandom::getrandom(&mut rand).map_err(|_| BackendError::Denied)?;
        self.sqn.set(s);
        let amf = [0, 0];
        let m = icell_aka::milenage(&self.k, &self.opc, &rand, &seq, &amf);
        Ok(ImsVector {
            rand,
            autn: icell_aka::autn(&seq, &amf, &m),
            xres: m.res,
            ck: m.ck,
            ik: m.ik,
        })
    }
    async fn assign_server(&self, p: &str, u: &str, s: &str) -> Result<Profile, BackendError> {
        Self::profile(p, u, Some(s.into()))
    }
}
fn key(name: &str) -> Result<Zeroizing<[u8; 16]>, Box<dyn std::error::Error>> {
    let s = Zeroizing::new(std::env::var(name)?);
    if s.len() != 32 || !s.is_ascii() {
        return Err("invalid test key".into());
    }
    let mut k = Zeroizing::new([0; 16]);
    for i in 0..16 {
        k[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(k)
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("ICELL_INTEGRATION_TEST").as_deref() != Ok("1") {
        return Err("synthetic integration test only".into());
    }
    let cfg = Config {
        realm: "ims.invalid".into(),
        scscf: "sip:scscf.ims.invalid".into(),
        subscribers: ["alice", "bob"]
            .into_iter()
            .map(|u| Subscriber {
                private: format!("{u}@ims.invalid"),
                public: format!("sip:{u}@ims.invalid"),
            })
            .collect(),
    };
    let mut a = Adapter::bind(
        cfg,
        Hss {
            k: key("ICELL_TEST_K")?,
            opc: key("ICELL_TEST_OPC")?,
            sqn: Cell::new(64),
        },
        "127.0.0.5:9890".parse()?,
        "127.0.0.4:9890".parse()?,
        "10.45.1.1:5060".parse()?,
        vec![
            (Ipv4Addr::new(10, 45, 0, 2), "sip:alice@ims.invalid".into()),
            (Ipv4Addr::new(10, 45, 0, 3), "sip:bob@ims.invalid".into()),
        ],
        17000,
    )
    .await
    .map_err(|_| "IMS DN adapter bind failed")?;
    println!("IMS isolated DN adapter ready");
    for _ in 0..128 {
        match a.step().await {
            Ok(()) => println!("IMS authorized DN frame relayed"),
            Err(Error::Timeout) => {}
            Err(_) => println!("IMS DN frame denied"),
        }
    }
    Ok(())
}
