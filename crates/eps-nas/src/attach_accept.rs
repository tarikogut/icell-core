//! TS 24.301 Rel10 EPS-only Attach Accept/Complete and IPv4 default bearer.
//! Plain inner EMM/ESM only; caller must verify or apply NAS security.
use super::{EmmHeader, MAX_PACKET};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Header(super::Error),
    Invalid,
    Truncated,
    Unsupported,
    TooLong,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guti {
    pub plmn: [u8; 3],
    pub mme_group_id: u16,
    pub mme_code: u8,
    pub m_tmsi: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultBearer {
    pub ebi: u8,
    pub pti: u8,
    pub qci: u8,
    pub apn: String,
    pub ipv4: [u8; 4],
}
#[derive(Clone, PartialEq, Eq)]
pub struct AttachAccept {
    pub plmn: [u8; 3],
    pub tac: u16,
    pub t3412: u8,
    pub guti: Option<Guti>,
    pub bearer: DefaultBearer,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachComplete {
    pub ebi: u8,
    pub pti: u8,
}
fn plmn(p: [u8; 3]) -> bool {
    let [a, b, c] = p;
    (a & 15) <= 9
        && (a >> 4) <= 9
        && (b & 15) <= 9
        && ((b >> 4) <= 9 || (b >> 4) == 15)
        && (c & 15) <= 9
        && (c >> 4) <= 9
}
fn ebi_pti(ebi: u8, pti: u8) -> Result<(), Error> {
    if !(5..=15).contains(&ebi) || pti == 0 || pti == 255 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
fn validate_bearer(b: &DefaultBearer) -> Result<(), Error> {
    ebi_pti(b.ebi, b.pti)?;
    if b.qci == 0 || b.apn.is_empty() || b.apn.len() > 99 || b.ipv4 == [0; 4] || b.ipv4[0] >= 224 {
        return Err(Error::Invalid);
    }
    if !b.apn.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.as_bytes()[0].is_ascii_alphanumeric()
            && l.as_bytes()[l.len() - 1].is_ascii_alphanumeric()
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if n > rest.len() {
        return Err(Error::Truncated);
    }
    let (a, b) = rest.split_at(n);
    *rest = b;
    Ok(a)
}
fn lv<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let n = take(rest, 1)?[0] as usize;
    take(rest, n)
}
fn lve<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let v = take(rest, 2)?;
    let n = u16::from_be_bytes([v[0], v[1]]) as usize;
    take(rest, n)
}
fn esm_request(b: &DefaultBearer) -> Result<Vec<u8>, Error> {
    validate_bearer(b)?;
    let mut apn = vec![];
    for l in b.apn.split('.') {
        apn.push(l.len() as u8);
        apn.extend(l.as_bytes());
    }
    if apn.len() > 100 {
        return Err(Error::Invalid);
    }
    let mut out = vec![(b.ebi << 4) | 2, b.pti, 0xc1, 1, b.qci, apn.len() as u8];
    out.extend(apn);
    out.extend([5, 1]);
    out.extend(b.ipv4);
    Ok(out)
}
fn decode_esm_request(mut data: &[u8]) -> Result<DefaultBearer, Error> {
    let h = take(&mut data, 3)?;
    if h[0] & 15 != 2 || h[2] != 0xc1 {
        return Err(Error::Unsupported);
    }
    let qos = lv(&mut data)?;
    if qos.len() != 1 {
        return Err(Error::Unsupported);
    }
    let mut apn = lv(&mut data)?;
    let mut labels = vec![];
    while !apn.is_empty() {
        let label = lv(&mut apn)?;
        labels.push(std::str::from_utf8(label).map_err(|_| Error::Invalid)?);
    }
    let addr = lv(&mut data)?;
    if addr.len() != 5 || addr[0] != 1 || !data.is_empty() {
        return Err(Error::Unsupported);
    }
    let b = DefaultBearer {
        ebi: h[0] >> 4,
        pti: h[1],
        qci: qos[0],
        apn: labels.join("."),
        ipv4: addr[1..].try_into().map_err(|_| Error::Invalid)?,
    };
    validate_bearer(&b)?;
    Ok(b)
}
fn validate_attach(a: &AttachAccept) -> Result<(), Error> {
    if !plmn(a.plmn) || a.tac == 0 || a.tac == 0xffff || !matches!(a.t3412 >> 5, 0..=2 | 7) {
        return Err(Error::Invalid);
    }
    if let Some(g) = a.guti {
        if g.plmn != a.plmn || g.m_tmsi == 0 || g.m_tmsi == u32::MAX {
            return Err(Error::Invalid);
        }
    }
    validate_bearer(&a.bearer)
}
pub fn encode_attach_accept(a: &AttachAccept) -> Result<Vec<u8>, Error> {
    validate_attach(a)?;
    let esm = esm_request(&a.bearer)?;
    let mut out = vec![0x07, 0x42, 1, a.t3412, 6, 0]; // type 0 TAI list, one TAI
    out.extend(a.plmn);
    out.extend(a.tac.to_be_bytes());
    out.extend((esm.len() as u16).to_be_bytes());
    out.extend(esm);
    if let Some(g) = a.guti {
        out.extend([0x50, 11, 0xf6]);
        out.extend(g.plmn);
        out.extend(g.mme_group_id.to_be_bytes());
        out.push(g.mme_code);
        out.extend(g.m_tmsi.to_be_bytes());
    }
    Ok(out)
}
pub fn decode_attach_accept(packet: &[u8]) -> Result<AttachAccept, Error> {
    let (h, mut data) = EmmHeader::decode(packet).map_err(Error::Header)?;
    if h.message_type != 0x42 {
        return Err(Error::Unsupported);
    }
    let mandatory = take(&mut data, 2)?;
    if mandatory[0] != 1 {
        return Err(Error::Unsupported);
    }
    let tai = lv(&mut data)?;
    if tai.len() != 6 || tai[0] != 0 {
        return Err(Error::Unsupported);
    }
    let plmn = tai[1..4].try_into().map_err(|_| Error::Invalid)?;
    let tac = u16::from_be_bytes([tai[4], tai[5]]);
    let bearer = decode_esm_request(lve(&mut data)?)?;
    let mut guti = None;
    if !data.is_empty() {
        if take(&mut data, 1)?[0] != 0x50 {
            return Err(Error::Unsupported);
        }
        let g = lv(&mut data)?;
        if g.len() != 11 || g[0] != 0xf6 || !data.is_empty() {
            return Err(Error::Unsupported);
        }
        guti = Some(Guti {
            plmn: g[1..4].try_into().map_err(|_| Error::Invalid)?,
            mme_group_id: u16::from_be_bytes([g[4], g[5]]),
            mme_code: g[6],
            m_tmsi: u32::from_be_bytes(g[7..11].try_into().map_err(|_| Error::Invalid)?),
        });
    }
    let a = AttachAccept {
        plmn,
        tac,
        t3412: mandatory[1],
        guti,
        bearer,
    };
    validate_attach(&a)?;
    Ok(a)
}
pub fn encode_attach_complete(a: AttachComplete) -> Result<Vec<u8>, Error> {
    if !(5..=15).contains(&a.ebi) || a.pti != 0 {
        return Err(Error::Invalid);
    }
    Ok(vec![0x07, 0x43, 0, 3, (a.ebi << 4) | 2, a.pti, 0xc2])
}
pub fn decode_attach_complete(packet: &[u8]) -> Result<AttachComplete, Error> {
    if packet.len() > MAX_PACKET {
        return Err(Error::TooLong);
    }
    let (h, mut data) = EmmHeader::decode(packet).map_err(Error::Header)?;
    if h.message_type != 0x43 {
        return Err(Error::Unsupported);
    }
    let esm = lve(&mut data)?;
    if esm.len() != 3 || esm[0] & 15 != 2 || esm[2] != 0xc2 || !data.is_empty() {
        return Err(Error::Unsupported);
    }
    let a = AttachComplete {
        ebi: esm[0] >> 4,
        pti: esm[1],
    };
    if !(5..=15).contains(&a.ebi) || a.pti != 0 {
        return Err(Error::Invalid);
    }
    Ok(a)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ts24301_independent_wire() {
        // One type-0 TAI, EPS-only result, IPv4 default bearer and GUTI.
        const W: &[u8] = &[
            0x07, 0x42, 0x01, 0x49, 0x06, 0x00, 0x99, 0xf9, 0x07, 0x00, 0x01, 0x00, 0x15, 0x52,
            0x01, 0xc1, 0x01, 0x09, 0x09, 0x08, b'i', b'n', b't', b'e', b'r', b'n', b'e', b't',
            0x05, 0x01, 10, 45, 0, 2, 0x50, 0x0b, 0xf6, 0x99, 0xf9, 0x07, 0x00, 0x01, 0x01, 0x12,
            0x34, 0x56, 0x78,
        ];
        let a = AttachAccept {
            plmn: [0x99, 0xf9, 0x07],
            tac: 1,
            t3412: 0x49,
            guti: Some(Guti {
                plmn: [0x99, 0xf9, 0x07],
                mme_group_id: 1,
                mme_code: 1,
                m_tmsi: 0x12345678,
            }),
            bearer: DefaultBearer {
                ebi: 5,
                pti: 1,
                qci: 9,
                apn: "internet".into(),
                ipv4: [10, 45, 0, 2],
            },
        };
        assert_eq!(encode_attach_accept(&a).unwrap(), W);
        assert!(decode_attach_accept(W).unwrap() == a);
        for n in 0..W.len() {
            if n != 34 {
                assert!(decode_attach_accept(&W[..n]).is_err(), "prefix {n}")
            }
        }
        let complete = [0x07, 0x43, 0, 3, 0x52, 0, 0xc2];
        assert_eq!(
            encode_attach_complete(AttachComplete { ebi: 5, pti: 0 }).unwrap(),
            complete
        );
        assert_eq!(
            decode_attach_complete(&complete).unwrap(),
            AttachComplete { ebi: 5, pti: 0 }
        );
        for n in 0..complete.len() {
            assert!(decode_attach_complete(&complete[..n]).is_err())
        }
        let mut wrong = complete;
        wrong[0] = 0x17;
        assert!(decode_attach_complete(&wrong).is_err());
    }
}
