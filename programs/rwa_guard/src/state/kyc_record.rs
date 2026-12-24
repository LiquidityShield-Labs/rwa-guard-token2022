use anchor_lang::prelude::*;

use crate::errors::RwaGuardError;

#[account]
#[derive(InitSpace)]
pub struct KycRecord {
    pub mint: Pubkey,
    pub wallet: Pubkey,
    pub is_active: bool,
    pub is_frozen: bool,
    pub tier: u8,
    /// Unix timestamp in seconds; `0` means no expiration.
    pub expires_at: i64,
    pub bump: u8,
}

impl KycRecord {
    pub fn validate_active(&self, now: i64, invalid_err: RwaGuardError) -> Result<()> {
        if !self.is_active || self.is_frozen {
            return Err(invalid_err.into());
        }
        if self.expires_at > 0 {
            require!(now <= self.expires_at, RwaGuardError::KycExpired);
        }
        Ok(())
    }
}
