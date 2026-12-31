//! Transfer a completed registration to the isolated signalling mobility harness.
use super::*;
use icell_nas_security::NasSecurity;
pub struct RegisteredMobility {
    pub amf_ue_id: u64,
    pub ran_ue_id: u32,
    pub stream: u16,
    pub supi: Supi,
    pub guti: Guti,
    pub security: NasSecurity,
}
impl Access<'_> {
    /// Only registration-only fixture: no N3/SMF configuration or active session.
    /// Once transferred, no second caller can use the old NAS state.
    pub fn take_registered_mobility(&mut self) -> Result<RegisteredMobility, Error> {
        if self.amf.data.is_some() {
            return Err(Error::State);
        }
        let ue = self.ue.as_mut().ok_or(Error::State)?;
        if ue.pending.is_some() || ue.active.is_some() {
            return Err(Error::State);
        }
        let (supi, security) = ue
            .controller
            .take_registered_context()
            .ok_or(Error::State)?;
        let info = RegisteredMobility {
            amf_ue_id: ue.amf_ue_id,
            ran_ue_id: ue.ran_ue_id,
            stream: ue.stream,
            supi,
            guti: self.amf.accept.guti.clone(),
            security,
        };
        let _ = self.ue.take();
        Ok(info)
    }
    pub fn validate_mobility_location(&self, loc: &NrLocation) -> Result<(), Error> {
        self.validate_location(loc)
    }
}
