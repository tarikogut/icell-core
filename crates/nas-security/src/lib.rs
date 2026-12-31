#![forbid(unsafe_code)]
//! Lab-only octet-aligned AES NAS algorithms and strict in-order 5GS framing.
//! Initial native security mode framing only; no EPS context or persistent state.
use aes::{
    cipher::{KeyIvInit, StreamCipher},
    Aes128,
};
use cmac::Cmac;
use ctr::Ctr64BE;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_NAS_COUNT: u32 = 0xff_ffff;
pub const MAX_PAYLOAD_LEN: usize = 65535;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidIdentity,
    InvalidBearer,
    UnsupportedAlgorithm,
    UnsupportedAbba,
    PacketTooLarge,
    InvalidFrame,
    UnexpectedSequence,
    AuthenticationFailed,
    CountExhausted,
    InvalidSecurityState,
    SecurityCapabilityMismatch,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// HMAC-SHA-256 KDF as specified in TS 33.220 Annex B. This module passes only
/// size-checked parameters and does not expose a general secret derivation API.
fn kdf(key: &[u8; 32], fc: u8, parameters: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("fixed key");
    mac.update(&[fc]);
    for p in parameters {
        mac.update(p);
        mac.update(&(p.len() as u16).to_be_bytes());
    }
    let mut data = mac.finalize().into_bytes();
    let out = data[..].try_into().expect("fixed output");
    data.as_mut_slice().zeroize();
    out
}

/// 5GS TS 33.501 A.7. Only decimal IMSI SUPI, and initial ABBA 0x0000,
/// supported. Pass only IMSI digits, without `imsi-` prefix.
pub fn derive_kamf(kseaf: &[u8; 32], imsi: &str, abba: &[u8]) -> Result<[u8; 32], Error> {
    if !(6..=15).contains(&imsi.len()) || !imsi.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidIdentity);
    }
    if abba != [0, 0] {
        return Err(Error::UnsupportedAbba);
    }
    Ok(kdf(kseaf, 0x6d, &[imsi.as_bytes(), abba]))
}

/// TS 33.501 Annex A.9: native 3GPP K_gNB from K_AMF and the last verified
/// uplink NAS COUNT (24-bit NAS count encoded as 32-bit). Do not pass the next
/// counter value or reuse the result across a fresh access context.
pub fn derive_kgnb(kamf: &[u8; 32], uplink_nas_count: u32) -> Result<[u8; 32], Error> {
    if uplink_nas_count > MAX_NAS_COUNT {
        return Err(Error::CountExhausted);
    }
    Ok(kdf(kamf, 0x6e, &[&uplink_nas_count.to_be_bytes(), &[1]]))
}

/// AES-128 NAS keys; no Debug/Clone and best-effort erasure on drop.
pub struct NasKeys {
    pub knas_enc: [u8; 16],
    pub knas_int: [u8; 16],
}
impl Drop for NasKeys {
    fn drop(&mut self) {
        self.knas_enc.zeroize();
        self.knas_int.zeroize();
    }
}

/// TS 33.501 Annex A.8: only algorithm identity 2 (128-NEA2/NIA2).
/// Any NULL, SNOW3G, ZUC or unrecognized identity is rejected.
pub fn derive_nas_keys(
    kamf: &[u8; 32],
    encryption_id: u8,
    integrity_id: u8,
) -> Result<NasKeys, Error> {
    if encryption_id != 2 || integrity_id != 2 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let enc = Zeroizing::new(kdf(kamf, 0x69, &[&[1], &[encryption_id]]));
    let int = Zeroizing::new(kdf(kamf, 0x69, &[&[2], &[integrity_id]]));
    Ok(NasKeys {
        knas_enc: enc[16..].try_into().expect("fixed slice"),
        knas_int: int[16..].try_into().expect("fixed slice"),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    Uplink = 0,
    Downlink = 1,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    ThreeGpp = 1,
    NonThreeGpp = 2,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Amf,
    Ue,
}
impl Role {
    fn transmit(self) -> Direction {
        match self {
            Self::Amf => Direction::Downlink,
            Self::Ue => Direction::Uplink,
        }
    }
    fn receive(self) -> Direction {
        match self {
            Self::Amf => Direction::Uplink,
            Self::Ue => Direction::Downlink,
        }
    }
}
fn prefix(count: u32, bearer: u8, direction: Direction) -> Result<[u8; 8], Error> {
    if bearer > 31 {
        return Err(Error::InvalidBearer);
    }
    let mut p = [0; 8];
    p[..4].copy_from_slice(&count.to_be_bytes());
    p[4] = (bearer << 3) | ((direction as u8) << 2);
    Ok(p)
}
/// Octet-aligned NEA2/EEA2 primitive. Full 32-bit COUNT here; the 5GS context
/// below restricts COUNT to 24 bits. Raw callers must enforce unique inputs.
pub fn nea2(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: Direction,
    message: &mut [u8],
) -> Result<(), Error> {
    if message.len() > MAX_PAYLOAD_LEN {
        return Err(Error::PacketTooLarge);
    }
    let p = prefix(count, bearer, direction)?;
    let mut iv = [0; 16];
    iv[..8].copy_from_slice(&p);
    let mut cipher = Ctr64BE::<Aes128>::new(key.into(), (&iv).into());
    cipher.apply_keystream(message);
    Ok(())
}
/// Octet-aligned NIA2/EIA2 primitive, returning most significant 32 MAC bits.
/// Raw callers must enforce replay policy; use NasSecurity for NAS framing.
pub fn nia2(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: Direction,
    message: &[u8],
) -> Result<[u8; 4], Error> {
    if message.len() > MAX_PAYLOAD_LEN + 1 {
        return Err(Error::PacketTooLarge);
    }
    let p = prefix(count, bearer, direction)?;
    let mut mac = <Cmac<Aes128> as Mac>::new_from_slice(key).expect("fixed key");
    mac.update(&p);
    mac.update(message);
    let mut data = mac.finalize().into_bytes();
    let result = data[..4].try_into().expect("fixed output");
    data.as_mut_slice().zeroize();
    Ok(result)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Initial,
    WaitingComplete,
    Active,
    Failed,
}

/// Single-access 5GS NAS context supporting explicit fresh native SMC/Complete
/// exchange and normal type 2 integrity/ciphering after activation.
/// Exact-next COUNT is a conservative lab policy: lost/reordered packets are
/// rejected rather than guessed. Never reuse the same keys with reset counts.
/// The caller must establish fresh keys and manage context lifecycle securely.
pub struct NasSecurity {
    keys: NasKeys,
    access: Access,
    role: Role,
    tx_next: u32,
    rx_next: u32,
    phase: Phase,
}
impl NasSecurity {
    /// Already-negotiated lab context. Do not use for the initial SMC exchange.
    pub fn new(keys: NasKeys, access: Access, role: Role) -> Self {
        Self {
            keys,
            access,
            role,
            tx_next: 0,
            rx_next: 0,
            phase: Phase::Active,
        }
    }
    /// Fresh native context, both directions starting at zero. Only the
    /// explicit security mode methods are enabled until SMC completes.
    pub fn new_initial(keys: NasKeys, access: Access, role: Role) -> Self {
        let mut context = Self::new(keys, access, role);
        context.phase = Phase::Initial;
        context
    }
    pub fn is_active(&self) -> bool {
        self.phase == Phase::Active
    }
    fn require_state(&self, role: Role, phase: Phase, tx: u32, rx: u32) -> Result<(), Error> {
        if self.role != role || self.phase != phase || self.tx_next != tx || self.rx_next != rx {
            return Err(Error::InvalidSecurityState);
        }
        Ok(())
    }
    /// AMF sends first native Security Mode Command, type 3, downlink count 0.
    /// Caller creates mandatory IEs including replayed UE security capabilities.
    pub fn protect_security_mode_command(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        self.require_state(Role::Amf, Phase::Initial, 0, 0)?;
        check_command(plain)?;
        let packet = self.protect_frame(plain, 3, false)?;
        self.phase = Phase::WaitingComplete;
        Ok(packet)
    }
    /// UE authenticates type 3, matches ngKSI & exact replayed capability bytes
    /// against its original values, and may then send a Security Mode Complete.
    /// The caller still checks optional IEs and procedure-specific semantics.
    pub fn unprotect_security_mode_command(
        &mut self,
        packet: &[u8],
        expected_ngksi: u8,
        expected_capabilities: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.require_state(Role::Ue, Phase::Initial, 0, 0)?;
        let mut plain = self.unprotect_frame(packet, 3, false)?;
        let valid = check_command(&plain).and_then(|()| {
            let n = usize::from(plain[5]);
            if expected_ngksi > 6
                || plain[4] != expected_ngksi
                || &plain[6..6 + n] != expected_capabilities
            {
                return Err(Error::SecurityCapabilityMismatch);
            }
            Ok(())
        });
        if let Err(error) = valid {
            self.phase = Phase::Failed;
            plain.zeroize();
            return Err(error);
        }
        self.phase = Phase::WaitingComplete;
        Ok(plain)
    }
    /// UE sends first Security Mode Complete (type 4), uplink count 0.
    pub fn protect_security_mode_complete(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        self.require_state(Role::Ue, Phase::WaitingComplete, 0, 1)?;
        check_complete(plain)?;
        let packet = self.protect_frame(plain, 4, true)?;
        self.phase = Phase::Active;
        Ok(packet)
    }
    /// AMF accepts first Security Mode Complete (type 4), uplink count 0.
    /// Type 2 processing becomes available only after this authenticated check.
    pub fn unprotect_security_mode_complete(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        self.require_state(Role::Amf, Phase::WaitingComplete, 1, 0)?;
        let mut plain = self.unprotect_frame(packet, 4, true)?;
        if let Err(error) = check_complete(&plain) {
            self.phase = Phase::Failed;
            plain.zeroize();
            return Err(error);
        }
        self.phase = Phase::Active;
        Ok(plain)
    }
    pub fn tx_count(&self) -> u32 {
        self.tx_next
    }
    pub fn rx_count(&self) -> u32 {
        self.rx_next
    }
    /// Protect a plain 5GMM message with EPD 0x7e and plain security header 0.
    pub fn protect(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() {
            return Err(Error::InvalidSecurityState);
        }
        self.protect_frame(plain, 2, true)
    }
    /// Initial NAS with valid existing native security context, type 1.
    /// Deliberately only clear mandatory 5GS Service Request or mobility /
    /// periodic Registration Request (no optional NAS container). UE only.
    pub fn protect_initial_mobility(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() || self.role != Role::Ue {
            return Err(Error::InvalidSecurityState);
        }
        check_initial_mobility(plain)?;
        self.protect_frame(plain, 1, false)
    }
    /// UE-side bounded signalling Service Request with encrypted zero-valued
    /// PDU-session-status container (TS24.501 4.4.6). No optional data bits.
    pub fn protect_initial_service_zero_status(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() || self.role != Role::Ue || plain.get(2) != Some(&0x4c) {
            return Err(Error::InvalidSecurityState);
        }
        check_initial_mobility(plain)?;
        let mut inner = Zeroizing::new(plain.to_vec());
        inner.extend([0x50, 2, 0, 0]);
        nea2(
            &self.keys.knas_enc,
            self.tx_next,
            self.access as u8,
            self.role.transmit(),
            &mut inner,
        )?;
        let mut outer = plain.to_vec();
        outer.extend([0x71, 0, 17]);
        outer.extend_from_slice(&inner);
        self.protect_frame(&outer, 1, false)
    }
    /// AMF verifies type 1 initial mobility NAS against existing COUNT/key.
    /// This is distinct from normal type 2; no downgrade fallback.
    pub fn unprotect_initial_mobility(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() || self.role != Role::Amf {
            return Err(Error::InvalidSecurityState);
        }
        let mut p = self.unprotect_frame(packet, 1, false)?;
        if check_initial_mobility(&p).is_ok() {
            return Ok(p);
        }
        // TS24.501 4.4.6 initial NAS with encrypted message container. For
        // signalling-only paging admit precisely a full Service Request with
        // identical clear fields and PDU-session-status bitmap all zero.
        let check = (|| {
            if p.len() != 33 || p.get(2) != Some(&0x4c) || p[13..16] != [0x71, 0, 17] {
                return Err(Error::InvalidFrame);
            }
            check_initial_mobility(&p[..13])?;
            let mut inner = Zeroizing::new(p[16..].to_vec());
            nea2(
                &self.keys.knas_enc,
                self.rx_next - 1,
                self.access as u8,
                self.role.receive(),
                &mut inner,
            )?;
            if inner[..13] != p[..13] || inner[13..] != [0x50, 2, 0, 0] {
                return Err(Error::InvalidFrame);
            }
            Ok(())
        })();
        if let Err(e) = check {
            p.zeroize();
            return Err(e);
        }
        p[13..].zeroize();
        p.truncate(13);
        Ok(p)
    }
    fn protect_frame(
        &mut self,
        plain: &[u8],
        header: u8,
        ciphered: bool,
    ) -> Result<Vec<u8>, Error> {
        if self.tx_next > MAX_NAS_COUNT {
            return Err(Error::CountExhausted);
        }
        check_plain(plain)?;
        let count = self.tx_next;
        let direction = self.role.transmit();
        let mut packet = Vec::with_capacity(7 + plain.len());
        packet.extend_from_slice(&[0x7e, header, 0, 0, 0, 0, count as u8]);
        packet.extend_from_slice(plain);
        if ciphered {
            nea2(
                &self.keys.knas_enc,
                count,
                self.access as u8,
                direction,
                &mut packet[7..],
            )?;
        }
        let tag = nia2(
            &self.keys.knas_int,
            count,
            self.access as u8,
            direction,
            &packet[6..],
        )?;
        packet[2..6].copy_from_slice(&tag);
        self.tx_next += 1;
        Ok(packet)
    }
    /// Authenticate the sequence and ciphertext before decryption. Do not
    /// advance receive count on malformed outer frames, replayed or forged packets.
    pub fn unprotect(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() {
            return Err(Error::InvalidSecurityState);
        }
        self.unprotect_frame(packet, 2, true)
    }
    fn unprotect_frame(
        &mut self,
        packet: &[u8],
        header: u8,
        ciphered: bool,
    ) -> Result<Vec<u8>, Error> {
        if self.rx_next > MAX_NAS_COUNT {
            return Err(Error::CountExhausted);
        }
        if packet.len() < 10 || packet[0..2] != [0x7e, header] {
            return Err(Error::InvalidFrame);
        }
        if packet.len() > MAX_PAYLOAD_LEN + 7 {
            return Err(Error::PacketTooLarge);
        }
        let count = self.rx_next;
        if packet[6] != count as u8 {
            return Err(Error::UnexpectedSequence);
        }
        let direction = self.role.receive();
        let expected = nia2(
            &self.keys.knas_int,
            count,
            self.access as u8,
            direction,
            &packet[6..],
        )?;
        if !bool::from(expected.ct_eq(&packet[2..6])) {
            return Err(Error::AuthenticationFailed);
        }
        let mut plaintext = packet[7..].to_vec();
        if ciphered {
            nea2(
                &self.keys.knas_enc,
                count,
                self.access as u8,
                direction,
                &mut plaintext,
            )?;
        }
        // A correctly authenticated packet consumes its COUNT even when the
        // inner content is malformed; this avoids reusing an accepted COUNT.
        self.rx_next += 1;
        if let Err(err) = check_plain(&plaintext) {
            plaintext.zeroize();
            return Err(err);
        }
        Ok(plaintext)
    }
}
fn check_plain(plain: &[u8]) -> Result<(), Error> {
    if plain.len() > MAX_PAYLOAD_LEN {
        return Err(Error::PacketTooLarge);
    }
    if plain.len() < 3 || plain[..2] != [0x7e, 0] {
        return Err(Error::InvalidFrame);
    }
    Ok(())
}

// TS 24.501 4.4.6: only clear mandatory initial NAS fields are admitted.
fn check_initial_mobility(plain: &[u8]) -> Result<(), Error> {
    check_plain(plain)?;
    match plain[2] {
        0x4c if plain.len() == 13
            && plain[4..6] == [0, 7]
            && plain[6] == 0xf4
            && plain[3] & 15 < 7
            && plain[3] >> 4 <= 2 =>
        {
            Ok(())
        }
        0x41 if plain.len() == 17
            && plain[4..6] == [0, 11]
            && plain[6] == 0xf2
            && plain[3] >> 4 < 7
            && matches!(plain[3] & 7, 2 | 3) =>
        {
            Ok(())
        }
        _ => Err(Error::InvalidFrame),
    }
}

// TS 24.501 8.2.25/26 mandatory initial SMC structure. Native ngKSI 0..6,
// 2/2 algorithms, LV replayed UE security capability with algorithm 2 support.
fn check_command(plain: &[u8]) -> Result<(), Error> {
    check_plain(plain)?;
    if plain.len() < 8 || plain[2] != 0x5d || plain[4] > 6 {
        return Err(Error::InvalidFrame);
    }
    if plain[3] != 0x22 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let n = usize::from(plain[5]);
    if n < 2 || n > plain.len() - 6 {
        return Err(Error::InvalidFrame);
    }
    if plain[6] & 0x20 == 0 || plain[7] & 0x20 == 0 {
        return Err(Error::UnsupportedAlgorithm);
    }
    Ok(())
}
fn check_complete(plain: &[u8]) -> Result<(), Error> {
    check_plain(plain)?;
    if plain[2] != 0x5e {
        return Err(Error::InvalidFrame);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
    }
    #[test]
    fn initial_service_container_integrity_cipher_and_replay() {
        let mut ue = NasSecurity::new(
            derive_nas_keys(&[0x55; 32], 2, 2).unwrap(),
            Access::ThreeGpp,
            Role::Ue,
        );
        let mut amf = NasSecurity::new(
            derive_nas_keys(&[0x55; 32], 2, 2).unwrap(),
            Access::ThreeGpp,
            Role::Amf,
        );
        let p = [0x7e, 0, 0x4c, 0x26, 0, 7, 0xf4, 0, 0x83, 0, 0, 0, 7];
        let packet = ue.protect_initial_service_zero_status(&p).unwrap();
        assert_eq!(packet.len(), 40);
        assert_ne!(&packet[23..], &p);
        let mut bad = packet.clone();
        bad[39] ^= 1;
        assert!(amf.unprotect_initial_mobility(&bad).is_err());
        assert_eq!(amf.rx_count(), 0);
        assert_eq!(amf.unprotect_initial_mobility(&packet).unwrap(), p);
        assert!(amf.unprotect_initial_mobility(&packet).is_err());
        assert!(amf.protect_initial_service_zero_status(&p).is_err());
    }
    #[test]
    fn kdf_independent_python_reference() {
        let kseaf = hex("5beb161059b19911976c78676691a98692312643257d3db7e07c6bb34dda59d9");
        let kamf = derive_kamf(&kseaf, "999070000000001", &[0, 0]).unwrap();
        assert_eq!(
            kamf,
            hex("1b0a49127a9f6f5dd01760ab3f91bc6d6768f01b3c6377362aee9a0aedac17a0")
        );
        let keys = derive_nas_keys(&kamf, 2, 2).unwrap();
        assert_eq!(keys.knas_enc, hex("dd92bc5955e614d8a371eedf4f5ff42f"));
        assert_eq!(keys.knas_int, hex("c0ae5f145f10643d68bed8661937f10d"));
        assert!(matches!(
            derive_kamf(&kseaf, "imsi-999070000000001", &[0, 0]),
            Err(Error::InvalidIdentity)
        ));
        assert!(matches!(
            derive_kamf(&kseaf, "999070000000001", &[0, 1]),
            Err(Error::UnsupportedAbba)
        ));
        assert!(matches!(
            derive_nas_keys(&kamf, 0, 2),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            derive_nas_keys(&kamf, 2, 0),
            Err(Error::UnsupportedAlgorithm)
        ));
    }
    #[test]
    fn eia2_etsi_c2_2() {
        let key = hex("d3c5d592327fb11c4035c6680af8c6d1");
        let message = hex::<8>("484583d5afe082ae");
        assert_eq!(
            nia2(&key, 0x398a59b4, 0x1a, Direction::Downlink, &message).unwrap(),
            hex("b93787e6")
        );
    }
    #[test]
    fn eea2_etsi_c1_1_octet_prefix() {
        // Official test is 253 bits. NAS is octet-aligned; verify its first 248 bits.
        let key = hex("d3c5d592327fb11c4035c6680af8c6d1");
        let plain = hex::<31>("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1");
        let mut result = plain;
        nea2(&key, 0x398a59b4, 0x15, Direction::Downlink, &mut result).unwrap();
        assert_eq!(
            result,
            hex("e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e")
        );
        nea2(&key, 0x398a59b4, 0x15, Direction::Downlink, &mut result).unwrap();
        assert_eq!(result, plain);
    }
    fn context(role: Role, access: Access) -> NasSecurity {
        NasSecurity::new(derive_nas_keys(&[7; 32], 2, 2).unwrap(), access, role)
    }
    #[test]
    fn protected_replay_tamper_direction_and_access() {
        let mut ue = context(Role::Ue, Access::ThreeGpp);
        let mut amf = context(Role::Amf, Access::ThreeGpp);
        let plain = [0x7e, 0, 0x43, 9, 8];
        let p = ue.protect(&plain).unwrap();
        let mut forged = p.clone();
        forged[8] ^= 1;
        assert_eq!(amf.unprotect(&forged), Err(Error::AuthenticationFailed));
        assert_eq!(amf.rx_count(), 0);
        assert_eq!(ue.unprotect(&p), Err(Error::AuthenticationFailed));
        assert_eq!(
            context(Role::Amf, Access::NonThreeGpp).unprotect(&p),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(amf.unprotect(&p).unwrap(), plain);
        assert_eq!(amf.unprotect(&p), Err(Error::UnexpectedSequence));
        assert_eq!(ue.unprotect(&amf.protect(&plain).unwrap()).unwrap(), plain);
        assert_eq!(amf.unprotect(&plain), Err(Error::InvalidFrame));
        let mut downgraded = ue.protect(&plain).unwrap();
        downgraded[1] = 1;
        assert_eq!(amf.unprotect(&downgraded), Err(Error::InvalidFrame));
    }
    #[test]
    fn counts_wrap_sequence_and_exhaust() {
        let mut ue = context(Role::Ue, Access::ThreeGpp);
        let mut amf = context(Role::Amf, Access::ThreeGpp);
        ue.tx_next = 255;
        amf.rx_next = 255;
        let plain = [0x7e, 0, 0x43];
        let p = ue.protect(&plain).unwrap();
        assert_eq!(p[6], 255);
        amf.unprotect(&p).unwrap();
        let p = ue.protect(&plain).unwrap();
        assert_eq!(p[6], 0);
        amf.unprotect(&p).unwrap();
        assert_eq!(amf.rx_count(), 257);
        ue.tx_next = MAX_NAS_COUNT;
        amf.rx_next = MAX_NAS_COUNT;
        let p = ue.protect(&plain).unwrap();
        amf.unprotect(&p).unwrap();
        assert_eq!(ue.protect(&plain), Err(Error::CountExhausted));
        assert_eq!(amf.unprotect(&p), Err(Error::CountExhausted));
    }
    #[test]
    fn input_limits_and_out_of_order() {
        let mut ue = context(Role::Ue, Access::ThreeGpp);
        let mut amf = context(Role::Amf, Access::ThreeGpp);
        assert_eq!(ue.protect(&[0x7e, 0x02, 1]), Err(Error::InvalidFrame));
        assert_eq!(
            ue.protect(&vec![0; MAX_PAYLOAD_LEN + 1]),
            Err(Error::PacketTooLarge)
        );
        assert_eq!(
            nia2(&[0; 16], 0, 32, Direction::Uplink, &[]),
            Err(Error::InvalidBearer)
        );
        let p1 = ue.protect(&[0x7e, 0, 1]).unwrap();
        let p2 = ue.protect(&[0x7e, 0, 2]).unwrap();
        assert_eq!(amf.unprotect(&p2), Err(Error::UnexpectedSequence));
        assert_eq!(amf.rx_count(), 0);
        assert_eq!(amf.unprotect(&p1).unwrap(), [0x7e, 0, 1]);
        assert_eq!(amf.unprotect(&p2).unwrap(), [0x7e, 0, 2]);
    }

    fn initial(role: Role) -> NasSecurity {
        NasSecurity::new_initial(
            derive_nas_keys(&[7; 32], 2, 2).unwrap(),
            Access::ThreeGpp,
            role,
        )
    }
    const SMC: [u8; 8] = [0x7e, 0, 0x5d, 0x22, 0, 2, 0x20, 0x20];
    const COMPLETE: [u8; 3] = [0x7e, 0, 0x5e];
    #[test]
    fn initial_security_mode_exchange_and_normal_traffic() {
        let mut ue = initial(Role::Ue);
        let mut amf = initial(Role::Amf);
        assert_eq!(ue.protect(&COMPLETE), Err(Error::InvalidSecurityState));
        assert_eq!(amf.protect(&SMC), Err(Error::InvalidSecurityState));
        assert_eq!(
            ue.protect_security_mode_command(&SMC),
            Err(Error::InvalidSecurityState)
        );
        assert_eq!(
            amf.protect_security_mode_complete(&COMPLETE),
            Err(Error::InvalidSecurityState)
        );
        let cmd = amf.protect_security_mode_command(&SMC).unwrap();
        assert_eq!(&cmd[..2], &[0x7e, 3]);
        assert_eq!(cmd[6], 0);
        assert_eq!(&cmd[7..], &SMC);
        assert_eq!(amf.tx_count(), 1);
        assert!(!amf.is_active());
        assert_eq!(
            amf.protect_security_mode_command(&SMC),
            Err(Error::InvalidSecurityState)
        );
        assert_eq!(
            ue.unprotect_security_mode_command(&cmd, 0, &[0x20, 0x20])
                .unwrap(),
            SMC
        );
        assert_eq!(
            ue.unprotect_security_mode_command(&cmd, 0, &[0x20, 0x20]),
            Err(Error::InvalidSecurityState)
        );
        let complete = ue.protect_security_mode_complete(&COMPLETE).unwrap();
        assert_eq!(&complete[..2], &[0x7e, 4]);
        assert_eq!(complete[6], 0);
        assert_ne!(&complete[7..], &COMPLETE);
        assert_eq!(
            amf.unprotect_security_mode_complete(&complete).unwrap(),
            COMPLETE
        );
        assert!(ue.is_active() && amf.is_active());
        assert_eq!(
            (ue.tx_count(), ue.rx_count(), amf.tx_count(), amf.rx_count()),
            (1, 1, 1, 1)
        );
        assert_eq!(
            amf.unprotect_security_mode_complete(&complete),
            Err(Error::InvalidSecurityState)
        );
        let p = amf.protect(&[0x7e, 0, 0x42]).unwrap();
        assert_eq!(p[6], 1);
        assert_eq!(ue.unprotect(&p).unwrap(), [0x7e, 0, 0x42]);
    }
    #[test]
    fn security_mode_rejects_tampering_wrong_type_count_and_capabilities() {
        let mut amf = initial(Role::Amf);
        let mut ue = initial(Role::Ue);
        let mut invalid = SMC;
        invalid[3] = 0x20;
        assert_eq!(
            amf.protect_security_mode_command(&invalid),
            Err(Error::UnsupportedAlgorithm)
        );
        let cmd = amf.protect_security_mode_command(&SMC).unwrap();
        for (index, value, expected) in [
            (1, 2, Error::InvalidFrame),
            (6, 1, Error::UnexpectedSequence),
            (8, 1, Error::AuthenticationFailed),
        ] {
            let mut bad = cmd.clone();
            bad[index] = value;
            assert_eq!(
                ue.unprotect_security_mode_command(&bad, 0, &[0x20, 0x20]),
                Err(expected)
            );
            assert_eq!(ue.rx_count(), 0);
        }
        let mut ue2 = initial(Role::Ue);
        assert_eq!(
            ue2.unprotect_security_mode_command(&cmd, 0, &[0x21, 0x20]),
            Err(Error::SecurityCapabilityMismatch)
        );
        assert_eq!(
            ue2.protect_security_mode_complete(&COMPLETE),
            Err(Error::InvalidSecurityState)
        );
        ue.unprotect_security_mode_command(&cmd, 0, &[0x20, 0x20])
            .unwrap();
        let packet = ue.protect_security_mode_complete(&COMPLETE).unwrap();
        for (index, value, expected) in [
            (1, 3, Error::InvalidFrame),
            (6, 1, Error::UnexpectedSequence),
            (2, packet[2] ^ 1, Error::AuthenticationFailed),
        ] {
            let mut bad = packet.clone();
            bad[index] = value;
            assert_eq!(amf.unprotect_security_mode_complete(&bad), Err(expected));
            assert_eq!(amf.rx_count(), 0);
        }
        amf.unprotect_security_mode_complete(&packet).unwrap();
    }
    #[test]
    fn kgnb_independent_reference() {
        let k = hex("1b0a49127a9f6f5dd01760ab3f91bc6d6768f01b3c6377362aee9a0aedac17a0");
        assert_eq!(
            derive_kgnb(&k, 0).unwrap(),
            hex("307414f84ecea8dd8ff9673a87c6a6ae6bddfb6cc2449ced22c7266acd3d48e1")
        );
        assert_ne!(derive_kgnb(&k, 1).unwrap(), derive_kgnb(&k, 0).unwrap());
        assert_eq!(
            derive_kgnb(&k, MAX_NAS_COUNT + 1),
            Err(Error::CountExhausted)
        );
    }
}
