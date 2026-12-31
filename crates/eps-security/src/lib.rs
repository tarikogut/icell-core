#![forbid(unsafe_code)]
//! Isolated EPS lab key derivation and ordinary protected EMM framing.
use hmac::{Hmac, Mac};
use icell_nas_security::{nea2, nia2, Direction, MAX_NAS_COUNT, MAX_PAYLOAD_LEN};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPlmn,
    UnsupportedAlgorithm,
    InvalidFrame,
    InvalidSecurityState,
    PacketTooLarge,
    UnexpectedSequence,
    AuthenticationFailed,
    SecurityCapabilityMismatch,
    CountExhausted,
    Crypto,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
fn kdf(key: &[u8; 32], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("fixed HMAC key");
    h.update(&[fc]);
    for p in params {
        h.update(p);
        h.update(&(p.len() as u16).to_be_bytes());
    }
    let mut v = h.finalize().into_bytes();
    let out = v[..].try_into().expect("fixed output");
    v.as_mut_slice().zeroize();
    out
}
/// TS 33.401 A.2 SN id; use exact decimal MCC (3), MNC (2 or 3) digits.
/// This preserves the distinction between two-digit and three-digit MNC.
pub fn encode_plmn(mcc: &str, mnc: &str) -> Result<[u8; 3], Error> {
    let a = mcc.as_bytes();
    let b = mnc.as_bytes();
    if a.len() != 3 || !(2..=3).contains(&b.len()) || !a.iter().chain(b).all(u8::is_ascii_digit) {
        return Err(Error::InvalidPlmn);
    }
    let d = |x: u8| x - b'0';
    Ok([
        (d(a[1]) << 4) | d(a[0]),
        ((if b.len() == 3 { d(b[2]) } else { 15 }) << 4) | d(a[2]),
        (d(b[1]) << 4) | d(b[0]),
    ])
}
/// TS 33.401 A.2: HMAC(CK||IK, FC10 || encoded PLMN || L0 || SQNxorAK || L1).
/// Supply the six concealed SQN octets from the matching authenticated AUTN.
/// Caller must enforce authorization, fresh RAND/SQN and AKA state.
pub fn derive_kasme(
    ck: &[u8; 16],
    ik: &[u8; 16],
    mcc: &str,
    mnc: &str,
    sqn_xor_ak: &[u8; 6],
) -> Result<[u8; 32], Error> {
    let plmn = encode_plmn(mcc, mnc)?;
    let mut key = Zeroizing::new([0; 32]);
    key[..16].copy_from_slice(ck);
    key[16..].copy_from_slice(ik);
    Ok(kdf(&key, 0x10, &[&plmn, sqn_xor_ak]))
}
/// TS 33.401 A.3: derive KeNB from KASME and 32-bit uplink NAS COUNT.
/// Caller uses the count of the last verified Security Mode Complete/required
/// procedure. No RRC key establishment or S1AP activation is provided here.
pub fn derive_kenb(kasme: &[u8; 32], uplink_count: u32) -> Result<[u8; 32], Error> {
    if uplink_count > MAX_NAS_COUNT {
        return Err(Error::CountExhausted);
    }
    Ok(kdf(kasme, 0x11, &[&uplink_count.to_be_bytes()]))
}
/// Deliberately non-Debug, non-Clone; best effort erasure on drop.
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
/// TS 33.401 A.7: only 128-EEA2/EIA2. Reject NULL/SNOW3G/ZUC.
pub fn derive_nas_keys(
    kasme: &[u8; 32],
    encryption_id: u8,
    integrity_id: u8,
) -> Result<NasKeys, Error> {
    if encryption_id != 2 || integrity_id != 2 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let enc = Zeroizing::new(kdf(kasme, 0x15, &[&[1], &[2]]));
    let int = Zeroizing::new(kdf(kasme, 0x15, &[&[2], &[2]]));
    Ok(NasKeys {
        knas_enc: enc[16..].try_into().expect("fixed slice"),
        knas_int: int[16..].try_into().expect("fixed slice"),
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Mme,
    Ue,
}
impl Role {
    fn tx(self) -> Direction {
        match self {
            Self::Mme => Direction::Downlink,
            Self::Ue => Direction::Uplink,
        }
    }
    fn rx(self) -> Direction {
        match self {
            Self::Mme => Direction::Uplink,
            Self::Ue => Direction::Downlink,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Initial,
    Waiting,
    Active,
    Failed,
}
/// Fresh, native, single EPS context. Only EMM, types 3/4 initial and type 2
/// thereafter. COUNT is exact next (no reorder/loss recovery), bearer is zero.
/// Fresh keys must be used; never reinitialize COUNT on reused keys.
pub struct EpsSecurity {
    keys: NasKeys,
    role: Role,
    phase: Phase,
    tx_next: u32,
    rx_next: u32,
}
impl EpsSecurity {
    pub fn new_initial(keys: NasKeys, role: Role) -> Self {
        Self {
            keys,
            role,
            phase: Phase::Initial,
            tx_next: 0,
            rx_next: 0,
        }
    }
    pub fn is_active(&self) -> bool {
        self.phase == Phase::Active
    }
    pub fn tx_count(&self) -> u32 {
        self.tx_next
    }
    pub fn rx_count(&self) -> u32 {
        self.rx_next
    }
    fn state(&self, role: Role, phase: Phase, tx: u32, rx: u32) -> Result<(), Error> {
        if self.role != role || self.phase != phase || self.tx_next != tx || self.rx_next != rx {
            return Err(Error::InvalidSecurityState);
        }
        Ok(())
    }
    pub fn protect_security_mode_command(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        self.state(Role::Mme, Phase::Initial, 0, 0)?;
        check_command(plain)?;
        let p = self.protect_frame(plain, 3, false)?;
        self.phase = Phase::Waiting;
        Ok(p)
    }
    /// Expected native eKSI and the exact replayed UE *security capability* value
    /// bytes (not including LV length; caller computes the EPS security capability IE).
    pub fn unprotect_security_mode_command(
        &mut self,
        packet: &[u8],
        eksi: u8,
        capabilities: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.state(Role::Ue, Phase::Initial, 0, 0)?;
        let mut plain = self.unprotect_frame(packet, 3, false)?;
        let valid = check_command(&plain).and_then(|()| {
            let n = usize::from(plain[4]);
            if eksi > 6 || plain[3] != eksi || &plain[5..5 + n] != capabilities {
                return Err(Error::SecurityCapabilityMismatch);
            }
            Ok(())
        });
        if let Err(e) = valid {
            self.phase = Phase::Failed;
            plain.zeroize();
            return Err(e);
        }
        self.phase = Phase::Waiting;
        Ok(plain)
    }
    pub fn protect_security_mode_complete(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        self.state(Role::Ue, Phase::Waiting, 0, 1)?;
        check_complete(plain)?;
        let p = self.protect_frame(plain, 4, true)?;
        self.phase = Phase::Active;
        Ok(p)
    }
    pub fn unprotect_security_mode_complete(&mut self, p: &[u8]) -> Result<Vec<u8>, Error> {
        self.state(Role::Mme, Phase::Waiting, 1, 0)?;
        let mut plain = self.unprotect_frame(p, 4, true)?;
        if let Err(e) = check_complete(&plain) {
            self.phase = Phase::Failed;
            plain.zeroize();
            return Err(e);
        }
        self.phase = Phase::Active;
        Ok(plain)
    }
    pub fn protect(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() {
            return Err(Error::InvalidSecurityState);
        }
        self.protect_frame(plain, 2, true)
    }
    pub fn unprotect(&mut self, p: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.is_active() {
            return Err(Error::InvalidSecurityState);
        }
        self.unprotect_frame(p, 2, true)
    }
    fn protect_frame(&mut self, plain: &[u8], sht: u8, ciphered: bool) -> Result<Vec<u8>, Error> {
        if self.tx_next > MAX_NAS_COUNT {
            return Err(Error::CountExhausted);
        }
        check_plain(plain)?;
        let count = self.tx_next;
        let direction = self.role.tx();
        let mut p = Vec::with_capacity(6 + plain.len());
        p.extend_from_slice(&[(sht << 4) | 7, 0, 0, 0, 0, count as u8]);
        p.extend_from_slice(plain);
        if ciphered {
            nea2(&self.keys.knas_enc, count, 0, direction, &mut p[6..])
                .map_err(|_| Error::Crypto)?;
        }
        let tag =
            nia2(&self.keys.knas_int, count, 0, direction, &p[5..]).map_err(|_| Error::Crypto)?;
        p[1..5].copy_from_slice(&tag);
        self.tx_next += 1;
        Ok(p)
    }
    fn unprotect_frame(&mut self, p: &[u8], sht: u8, ciphered: bool) -> Result<Vec<u8>, Error> {
        if self.rx_next > MAX_NAS_COUNT {
            return Err(Error::CountExhausted);
        }
        if p.len() < 8 || p[0] != ((sht << 4) | 7) {
            return Err(Error::InvalidFrame);
        }
        if p.len() > MAX_PAYLOAD_LEN + 6 {
            return Err(Error::PacketTooLarge);
        }
        let count = self.rx_next;
        if p[5] != count as u8 {
            return Err(Error::UnexpectedSequence);
        }
        let direction = self.role.rx();
        let tag =
            nia2(&self.keys.knas_int, count, 0, direction, &p[5..]).map_err(|_| Error::Crypto)?;
        if !bool::from(tag.ct_eq(&p[1..5])) {
            return Err(Error::AuthenticationFailed);
        }
        let mut plain = p[6..].to_vec();
        if ciphered {
            nea2(&self.keys.knas_enc, count, 0, direction, &mut plain)
                .map_err(|_| Error::Crypto)?;
        }
        self.rx_next += 1; // authenticated COUNT is consumed, including invalid inner message.
        if let Err(e) = check_plain(&plain) {
            plain.zeroize();
            return Err(e);
        }
        Ok(plain)
    }
}
fn check_plain(p: &[u8]) -> Result<(), Error> {
    if p.len() > MAX_PAYLOAD_LEN {
        return Err(Error::PacketTooLarge);
    }
    if p.len() < 2 || !(p[0] == 0x07 || (p.len() >= 3 && p[0] & 0x0f == 2)) {
        return Err(Error::InvalidFrame);
    }
    Ok(())
}
fn check_command(p: &[u8]) -> Result<(), Error> {
    check_plain(p)?;
    if p.len() < 7 || p[0] != 0x07 || p[1] != 0x5d || p[3] > 6 {
        return Err(Error::InvalidFrame);
    }
    if p[2] != 0x22 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let n = usize::from(p[4]);
    if n < 2 || n > p.len() - 5 {
        return Err(Error::InvalidFrame);
    }
    if p[5] & 0x20 == 0 || p[6] & 0x20 == 0 {
        return Err(Error::UnsupportedAlgorithm);
    }
    Ok(())
}
fn check_complete(p: &[u8]) -> Result<(), Error> {
    check_plain(p)?;
    if p[0] != 0x07 || p[1] != 0x5e {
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
    fn key_derivation_independent_python_reference() {
        let ck = hex("b40ba9a3c58b2a05bbf0d987b21bf8cb");
        let ik = hex("f769bcd751044604127672711c6d3441");
        let sqnak = hex("55f328b43577");
        let k = derive_kasme(&ck, &ik, "999", "070", &sqnak).unwrap();
        assert_eq!(
            k,
            hex("ce0d785437b33fb6410374c39be2c9edc13d23e48577147660472d2efb40700f")
        );
        let keys = derive_nas_keys(&k, 2, 2).unwrap();
        assert_eq!(keys.knas_enc, hex("fe22cc0dacd96b218f8967403cde64c6"));
        assert_eq!(keys.knas_int, hex("ce4144deb3613f6d87c877e8e879e4ed"));
        let k = derive_kasme(&ck, &ik, "999", "07", &sqnak).unwrap();
        assert_eq!(
            k,
            hex("b9d5ef74fe4e958144c64c6fbac17c0bb0425fc6db5d35f9f47c14197111ca05")
        );
        let keys = derive_nas_keys(&k, 2, 2).unwrap();
        assert_eq!(keys.knas_enc, hex("5a96ba54d277c0b67acfae102ddaec28"));
        assert_eq!(keys.knas_int, hex("800fb4261f1f6a61b8460d44dfe5a799"));
        assert!(matches!(
            derive_nas_keys(&k, 0, 2),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            derive_nas_keys(&k, 2, 0),
            Err(Error::UnsupportedAlgorithm)
        ));
    }
    #[test]
    fn kenb_independent_reference() {
        let key = hex("ce0d785437b33fb6410374c39be2c9edc13d23e48577147660472d2efb40700f");
        assert_eq!(
            derive_kenb(&key, 0).unwrap(),
            hex("35e1853b29b1f9a45e175cc8d98e74aa0f569fac746347b870b14f9cc5ddb4bd")
        );
        assert_eq!(
            derive_kenb(&key, MAX_NAS_COUNT + 1),
            Err(Error::CountExhausted)
        );
    }
    #[test]
    fn plmn_encoding() {
        assert_eq!(encode_plmn("310", "260").unwrap(), [0x13, 0x00, 0x62]);
        assert_eq!(encode_plmn("001", "01").unwrap(), [0x00, 0xf1, 0x10]);
        assert_eq!(encode_plmn("999", "070").unwrap(), [0x99, 0x09, 0x70]);
        assert_eq!(encode_plmn("999", "07").unwrap(), [0x99, 0xf9, 0x70]);
        assert_eq!(encode_plmn("99", "07"), Err(Error::InvalidPlmn));
        assert_eq!(encode_plmn("999", "A7"), Err(Error::InvalidPlmn));
    }
    const COMMAND: [u8; 7] = [7, 0x5d, 0x22, 0, 2, 0x20, 0x20];
    const COMPLETE: [u8; 2] = [7, 0x5e];
    fn initial(role: Role) -> EpsSecurity {
        EpsSecurity::new_initial(derive_nas_keys(&[7; 32], 2, 2).unwrap(), role)
    }
    fn activate(m: &mut EpsSecurity, u: &mut EpsSecurity) {
        let c = m.protect_security_mode_command(&COMMAND).unwrap();
        assert_eq!(c[0], 0x37);
        assert_eq!(c[5], 0);
        assert_eq!(&c[6..], &COMMAND);
        u.unprotect_security_mode_command(&c, 0, &[0x20, 0x20])
            .unwrap();
        let p = u.protect_security_mode_complete(&COMPLETE).unwrap();
        assert_eq!(p[0], 0x47);
        assert_eq!(p[5], 0);
        assert_ne!(&p[6..], &COMPLETE);
        m.unprotect_security_mode_complete(&p).unwrap();
    }
    #[test]
    fn initial_exchange_and_ordinary_frames() {
        let mut m = initial(Role::Mme);
        let mut u = initial(Role::Ue);
        assert_eq!(m.protect(&[7, 0x42]), Err(Error::InvalidSecurityState));
        assert_eq!(
            u.protect_security_mode_command(&COMMAND),
            Err(Error::InvalidSecurityState)
        );
        assert_eq!(
            m.protect_security_mode_complete(&COMPLETE),
            Err(Error::InvalidSecurityState)
        );
        activate(&mut m, &mut u);
        assert!(m.is_active() && u.is_active());
        assert_eq!(
            (m.tx_count(), m.rx_count(), u.tx_count(), u.rx_count()),
            (1, 1, 1, 1)
        );
        let p = m.protect(&[7, 0x42]).unwrap();
        assert_eq!(p[0], 0x27);
        assert_eq!(p[5], 1);
        assert_eq!(u.unprotect(&p).unwrap(), [7, 0x42]);
        assert_eq!(u.unprotect(&p), Err(Error::UnexpectedSequence));
        assert_eq!(m.unprotect(&[7, 0x43]), Err(Error::InvalidFrame));
        let p = u.protect(&[7, 0x43]).unwrap();
        assert_eq!(m.unprotect(&p).unwrap(), [7, 0x43]);
    }
    #[test]
    fn initial_tamper_and_replay() {
        let mut m = initial(Role::Mme);
        let mut u = initial(Role::Ue);
        let mut bad = COMMAND;
        bad[2] = 0x20;
        assert_eq!(
            m.protect_security_mode_command(&bad),
            Err(Error::UnsupportedAlgorithm)
        );
        let c = m.protect_security_mode_command(&COMMAND).unwrap();
        assert_eq!(
            m.protect_security_mode_command(&COMMAND),
            Err(Error::InvalidSecurityState)
        );
        for (i, x, e) in [
            (0, 0x27, Error::InvalidFrame),
            (5, 1, Error::UnexpectedSequence),
            (6, 0, Error::AuthenticationFailed),
        ] {
            let mut p = c.clone();
            p[i] = x;
            assert_eq!(
                u.unprotect_security_mode_command(&p, 0, &[0x20, 0x20]),
                Err(e)
            );
            assert_eq!(u.rx_count(), 0);
        }
        let mut u2 = initial(Role::Ue);
        assert_eq!(
            u2.unprotect_security_mode_command(&c, 0, &[0x21, 0x20]),
            Err(Error::SecurityCapabilityMismatch)
        );
        assert_eq!(
            u2.protect_security_mode_complete(&COMPLETE),
            Err(Error::InvalidSecurityState)
        );
        u.unprotect_security_mode_command(&c, 0, &[0x20, 0x20])
            .unwrap();
        assert_eq!(
            u.unprotect_security_mode_command(&c, 0, &[0x20, 0x20]),
            Err(Error::InvalidSecurityState)
        );
        let p = u.protect_security_mode_complete(&COMPLETE).unwrap();
        for (i, x, e) in [
            (0, 0x37, Error::InvalidFrame),
            (5, 1, Error::UnexpectedSequence),
            (2, p[2] ^ 1, Error::AuthenticationFailed),
        ] {
            let mut bad = p.clone();
            bad[i] = x;
            assert_eq!(m.unprotect_security_mode_complete(&bad), Err(e));
            assert_eq!(m.rx_count(), 0);
        }
        m.unprotect_security_mode_complete(&p).unwrap();
        assert_eq!(
            m.unprotect_security_mode_complete(&p),
            Err(Error::InvalidSecurityState)
        );
    }
    #[test]
    fn count_limits_direction_and_order() {
        let mut m = initial(Role::Mme);
        let mut u = initial(Role::Ue);
        activate(&mut m, &mut u);
        let p1 = m.protect(&[7, 0x42]).unwrap();
        let p2 = m.protect(&[7, 0x42]).unwrap();
        assert_eq!(u.unprotect(&p2), Err(Error::UnexpectedSequence));
        assert_eq!(m.unprotect(&p1), Err(Error::AuthenticationFailed));
        u.unprotect(&p1).unwrap();
        u.unprotect(&p2).unwrap();
        m.tx_next = 255;
        u.rx_next = 255;
        for seq in [255, 0] {
            let p = m.protect(&[7, 0x42]).unwrap();
            assert_eq!(p[5], seq);
            u.unprotect(&p).unwrap();
        }
        m.tx_next = MAX_NAS_COUNT;
        u.rx_next = MAX_NAS_COUNT;
        let p = m.protect(&[7, 0x42]).unwrap();
        u.unprotect(&p).unwrap();
        assert_eq!(m.protect(&[7, 0x42]), Err(Error::CountExhausted));
        assert_eq!(u.unprotect(&p), Err(Error::CountExhausted));
    }
}
