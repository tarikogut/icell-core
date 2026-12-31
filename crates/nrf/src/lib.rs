//! Offline NRF state machine; no SBI transport, authentication or network I/O.
use std::collections::{BTreeMap, BTreeSet};

const MAX_SERVICES: usize = 32;
const MAX_PROFILES: usize = 4096;
const MAX_SERVICE_NAME: usize = 64;
const MAX_HEARTBEAT_SECONDS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidId,
    InvalidServiceName,
    InvalidProfile,
    InvalidHeartbeat,
    InvalidCapacity,
    DuplicateService,
    DuplicateInstance,
    NotFound,
    Capacity,
    TimeReversed,
    TimeOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InstanceId([u8; 16]);

impl InstanceId {
    /// Parse the canonical 8-4-4-4-12 hexadecimal UUID representation.
    pub fn parse(value: &str) -> Result<Self, Error> {
        fn hex(byte: u8) -> Result<u8, Error> {
            match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                b'A'..=b'F' => Ok(byte - b'A' + 10),
                _ => Err(Error::InvalidId),
            }
        }
        let bytes = value.as_bytes();
        if bytes.len() != 36 {
            return Err(Error::InvalidId);
        }
        let mut out = [0u8; 16];
        let mut i = 0;
        for (pos, &byte) in bytes.iter().enumerate() {
            if [8, 13, 18, 23].contains(&pos) {
                if byte != b'-' {
                    return Err(Error::InvalidId);
                }
            } else {
                let nibble = hex(byte)?;
                if i % 2 == 0 {
                    out[i / 2] = nibble << 4;
                } else {
                    out[i / 2] |= nibble;
                }
                i += 1;
            }
        }
        if out == [0; 16] {
            return Err(Error::InvalidId);
        }
        Ok(Self(out))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfType {
    Amf,
    Smf,
    Upf,
    Ausf,
    Udm,
    Udr,
    Pcf,
    Nrf,
    Nssf,
    Nef,
    Bsf,
    Smsf,
    Scp,
    Sepp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Registered,
    Suspended,
    Undiscoverable,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceName(String);

impl ServiceName {
    pub fn parse(value: &str) -> Result<Self, Error> {
        if value.is_empty()
            || value.len() > MAX_SERVICE_NAME
            || !value.starts_with('n')
            || !value.contains('-')
            || value.split('-').any(|p| p.is_empty())
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::InvalidServiceName);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub name: ServiceName,
    pub status: Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: InstanceId,
    pub nf_type: NfType,
    pub status: Status,
    pub services: Vec<Service>,
}

impl Profile {
    fn validate(&self) -> Result<(), Error> {
        if self.services.len() > MAX_SERVICES || self.status == Status::Suspended {
            return Err(Error::InvalidProfile);
        }
        let mut names = BTreeSet::new();
        for service in &self.services {
            if !names.insert(&service.name) {
                return Err(Error::DuplicateService);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct Entry {
    profile: Profile,
    deadline: u64,
    expired: bool,
}

/// A deterministic offline clock in seconds: callers supply nondecreasing ticks.
/// Expiry is based on heartbeat interval plus configurable grace.
#[derive(Debug)]
pub struct Registry {
    entries: BTreeMap<InstanceId, Entry>,
    capacity: usize,
    interval: u64,
    grace: u64,
    now: u64,
}

impl Registry {
    pub fn new(capacity: usize, interval: u64, grace: u64) -> Result<Self, Error> {
        if capacity == 0 || capacity > MAX_PROFILES {
            return Err(Error::InvalidCapacity);
        }
        if interval == 0
            || interval > MAX_HEARTBEAT_SECONDS
            || grace == 0
            || grace > MAX_HEARTBEAT_SECONDS
        {
            return Err(Error::InvalidHeartbeat);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
            interval,
            grace,
            now: 0,
        })
    }
    pub fn heartbeat_interval(&self) -> u64 {
        self.interval
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn deadline(&self, now: u64) -> Result<u64, Error> {
        now.checked_add(self.interval)
            .and_then(|n| n.checked_add(self.grace))
            .ok_or(Error::TimeOverflow)
    }

    /// Expiry suspends profiles instead of deleting them. Services of suspended
    /// profiles are never discoverable, including after a stale heartbeat.
    pub fn advance(&mut self, now: u64) -> Result<Vec<InstanceId>, Error> {
        if now < self.now {
            return Err(Error::TimeReversed);
        }
        self.now = now;
        let mut expired = Vec::new();
        for entry in self.entries.values_mut() {
            if !entry.expired && now >= entry.deadline {
                entry.expired = true;
                entry.profile.status = Status::Suspended;
                expired.push(entry.profile.id);
            }
        }
        Ok(expired)
    }

    /// Create-only local operation; duplicate IDs must be updated explicitly.
    pub fn register(&mut self, profile: Profile, now: u64) -> Result<(), Error> {
        profile.validate()?;
        let deadline = self.deadline(now)?;
        self.advance(now)?;
        if self.entries.contains_key(&profile.id) {
            return Err(Error::DuplicateInstance);
        }
        if self.entries.len() == self.capacity {
            return Err(Error::Capacity);
        }
        self.entries.insert(
            profile.id,
            Entry {
                profile,
                deadline,
                expired: false,
            },
        );
        Ok(())
    }

    /// Explicit full profile replacement; identity and NF type are immutable.
    pub fn update(&mut self, profile: Profile, now: u64) -> Result<(), Error> {
        profile.validate()?;
        let deadline = self.deadline(now)?;
        self.advance(now)?;
        let entry = self.entries.get_mut(&profile.id).ok_or(Error::NotFound)?;
        if entry.profile.nf_type != profile.nf_type {
            return Err(Error::InvalidProfile);
        }
        *entry = Entry {
            profile,
            deadline,
            expired: false,
        };
        Ok(())
    }

    /// Explicit status supplied by the NF (as in the heartbeat operation).
    /// Recovery from expiry is allowed only with REGISTERED or UNDISCOVERABLE.
    pub fn heartbeat(&mut self, id: InstanceId, status: Status, now: u64) -> Result<(), Error> {
        if status == Status::Suspended {
            return Err(Error::InvalidProfile);
        }
        let deadline = self.deadline(now)?;
        self.advance(now)?;
        let entry = self.entries.get_mut(&id).ok_or(Error::NotFound)?;
        entry.deadline = deadline;
        entry.expired = false;
        entry.profile.status = status;
        Ok(())
    }

    pub fn deregister(&mut self, id: InstanceId, now: u64) -> Result<Profile, Error> {
        self.advance(now)?;
        self.entries
            .remove(&id)
            .map(|entry| entry.profile)
            .ok_or(Error::NotFound)
    }

    /// Read a profile regardless of visibility, for local inspection.
    pub fn get(&mut self, id: InstanceId, now: u64) -> Result<Option<&Profile>, Error> {
        self.advance(now)?;
        Ok(self.entries.get(&id).map(|entry| &entry.profile))
    }

    /// Return registered NF instances matching the target type and at least one
    /// requested registered service (empty request permits any service).
    /// Returned snapshots contain registered services only.
    pub fn discover(
        &mut self,
        target: NfType,
        services: &[ServiceName],
        now: u64,
    ) -> Result<Vec<Profile>, Error> {
        if services.len() > MAX_SERVICES {
            return Err(Error::InvalidProfile);
        }
        let names: BTreeSet<_> = services.iter().collect();
        self.advance(now)?;
        let profiles = self
            .entries
            .values()
            .filter_map(|entry| {
                let p = &entry.profile;
                if p.nf_type != target || p.status != Status::Registered {
                    return None;
                }
                if !names.is_empty()
                    && !p
                        .services
                        .iter()
                        .any(|s| s.status == Status::Registered && names.contains(&s.name))
                {
                    return None;
                }
                let mut result = p.clone();
                result.services.retain(|s| {
                    s.status == Status::Registered && (names.is_empty() || names.contains(&s.name))
                });
                Some(result)
            })
            .collect();
        Ok(profiles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u8) -> InstanceId {
        InstanceId::parse(&format!("00000000-0000-4000-8000-0000000000{n:02x}")).unwrap()
    }
    fn name(s: &str) -> ServiceName {
        ServiceName::parse(s).unwrap()
    }
    fn profile(n: u8, nf_type: NfType, status: Status) -> Profile {
        Profile {
            id: id(n),
            nf_type,
            status,
            services: vec![Service {
                name: name("nsmf-pdusession"),
                status: Status::Registered,
            }],
        }
    }

    #[test]
    fn validates_identifiers_and_names() {
        assert_eq!(InstanceId::parse(""), Err(Error::InvalidId));
        assert_eq!(
            InstanceId::parse("00000000-0000-0000-0000-000000000000"),
            Err(Error::InvalidId)
        );
        assert_eq!(
            InstanceId::parse("00000000_0000-4000-8000-000000000001"),
            Err(Error::InvalidId)
        );
        assert_eq!(
            InstanceId::parse("00000000-0000-4000-8000-00000000000z"),
            Err(Error::InvalidId)
        );
        assert_eq!(
            InstanceId::parse("00000000-0000-4000-8000-00000000000A").unwrap(),
            id(10)
        );
        for s in ["", "NSMF-pdu", "nsmf--pdu", "nsmf-", "foo-pdu", "nsmf-pdu/"] {
            assert_eq!(ServiceName::parse(s), Err(Error::InvalidServiceName));
        }
    }

    #[test]
    fn lifecycle_and_capacity() {
        let mut r = Registry::new(1, 10, 2).unwrap();
        let p = profile(1, NfType::Smf, Status::Registered);
        assert!(r.is_empty());
        assert_eq!(r.update(p.clone(), 0), Err(Error::NotFound));
        r.register(p.clone(), 0).unwrap();
        assert_eq!(r.register(p.clone(), 1), Err(Error::DuplicateInstance));
        assert_eq!(
            r.register(profile(2, NfType::Smf, Status::Registered), 1),
            Err(Error::Capacity)
        );
        assert_eq!(r.get(id(1), 1).unwrap(), Some(&p));
        assert_eq!(
            r.update(profile(1, NfType::Amf, Status::Registered), 1),
            Err(Error::InvalidProfile)
        );
        r.update(profile(1, NfType::Smf, Status::Undiscoverable), 2)
            .unwrap();
        assert!(r.discover(NfType::Smf, &[], 2).unwrap().is_empty());
        assert_eq!(
            r.deregister(id(1), 2).unwrap().status,
            Status::Undiscoverable
        );
        assert_eq!(r.deregister(id(1), 2), Err(Error::NotFound));
        assert!(r.is_empty());
        r.register(profile(2, NfType::Smf, Status::Registered), 3)
            .unwrap();
    }

    #[test]
    fn discovers_only_matching_registered_services_and_instances() {
        let mut r = Registry::new(5, 20, 2).unwrap();
        let mut p = profile(1, NfType::Smf, Status::Registered);
        p.services.push(Service {
            name: name("nsmf-event-exposure"),
            status: Status::Suspended,
        });
        p.services.push(Service {
            name: name("nsmf-other"),
            status: Status::Registered,
        });
        r.register(p, 0).unwrap();
        r.register(profile(2, NfType::Smf, Status::Undiscoverable), 0)
            .unwrap();
        r.register(profile(3, NfType::Amf, Status::Registered), 0)
            .unwrap();
        let result = r
            .discover(NfType::Smf, &[name("nsmf-pdusession")], 1)
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, id(1));
        assert_eq!(result[0].services.len(), 1);
        assert_eq!(
            r.discover(NfType::Smf, &[], 1).unwrap()[0].services.len(),
            2
        );
        assert!(r
            .discover(NfType::Smf, &[name("nsmf-event-exposure")], 1)
            .unwrap()
            .is_empty());
        assert!(r.discover(NfType::Upf, &[], 1).unwrap().is_empty());
    }

    #[test]
    fn expiry_and_explicit_heartbeat_recovery() {
        let mut r = Registry::new(4, 10, 2).unwrap();
        r.register(profile(1, NfType::Smf, Status::Registered), 0)
            .unwrap();
        assert_eq!(r.discover(NfType::Smf, &[], 11).unwrap().len(), 1);
        assert_eq!(r.advance(12).unwrap(), vec![id(1)]);
        assert_eq!(r.get(id(1), 12).unwrap().unwrap().status, Status::Suspended);
        assert!(r.discover(NfType::Smf, &[], 30).unwrap().is_empty());
        assert_eq!(
            r.heartbeat(id(1), Status::Suspended, 30),
            Err(Error::InvalidProfile)
        );
        r.heartbeat(id(1), Status::Undiscoverable, 30).unwrap();
        assert!(r.discover(NfType::Smf, &[], 31).unwrap().is_empty());
        r.heartbeat(id(1), Status::Registered, 31).unwrap();
        assert_eq!(r.discover(NfType::Smf, &[], 42).unwrap().len(), 1);
        assert!(r.discover(NfType::Smf, &[], 43).unwrap().is_empty());
    }

    #[test]
    fn rejects_duplicate_and_oversized_profiles() {
        let mut r = Registry::new(4, 10, 2).unwrap();
        let mut p = profile(1, NfType::Smf, Status::Registered);
        p.services.push(p.services[0].clone());
        assert_eq!(r.register(p, 0), Err(Error::DuplicateService));
        let mut large = profile(1, NfType::Smf, Status::Registered);
        large.services = (0..33)
            .map(|n| Service {
                name: name(&format!("nsmf-service{n}")),
                status: Status::Registered,
            })
            .collect();
        assert_eq!(r.register(large, 0), Err(Error::InvalidProfile));
        assert_eq!(
            r.register(profile(1, NfType::Smf, Status::Suspended), 0),
            Err(Error::InvalidProfile)
        );
        assert!(r.is_empty());
    }

    #[test]
    fn rejects_invalid_clock_and_settings() {
        assert_eq!(Registry::new(0, 10, 1).unwrap_err(), Error::InvalidCapacity);
        assert_eq!(
            Registry::new(4097, 10, 1).unwrap_err(),
            Error::InvalidCapacity
        );
        assert_eq!(Registry::new(1, 0, 1).unwrap_err(), Error::InvalidHeartbeat);
        assert_eq!(
            Registry::new(1, 10, 0).unwrap_err(),
            Error::InvalidHeartbeat
        );
        let mut r = Registry::new(1, 10, 1).unwrap();
        r.advance(10).unwrap();
        assert_eq!(r.advance(9), Err(Error::TimeReversed));
        assert_eq!(
            r.register(profile(1, NfType::Smf, Status::Registered), u64::MAX),
            Err(Error::TimeOverflow)
        );
        assert_eq!(
            r.heartbeat(id(1), Status::Registered, 10),
            Err(Error::NotFound)
        );
        assert!(r.is_empty());
    }
}
