//! Per-wallet KYC/whitelist attestation state account.

use anchor_lang::prelude::*;

use crate::errors::RwaGuardError;

/// On-chain KYC status for a `(mint, wallet)` pair.
///
/// **PDA Seeds:** `[b"kyc", mint.key().as_ref(), wallet.key().as_ref()]`
///
/// **Expiry Boundary Semantics:**
/// - `expires_at == 0`: no expiration (perpetual until revoked or frozen).
/// - `expires_at > 0`: valid while `Clock::unix_timestamp <= expires_at`; expired when `now > expires_at`.
#[account]
#[derive(InitSpace)]
pub struct KycRecord {
    /// Associated Token-2022 mint address.
    pub mint: Pubkey,
    /// Wallet pubkey attested by this record.
    pub wallet: Pubkey,
    /// Whether KYC approval is currently active.
    pub is_active: bool,
    /// Compliance freeze override; when `true`, transfers/mints involving this wallet are blocked.
    pub is_frozen: bool,
    /// Investor classification / jurisdiction tier (application-defined, e.g., `1` = Qualified).
    pub tier: u8,
    /// Unix timestamp in seconds; `0` means no expiration. Must be `>= 0`.
    pub expires_at: i64,
    /// Canonical bump seed for this `KycRecord` PDA.
    pub bump: u8,
}

impl KycRecord {
    /// Enforces that this KYC record is active, non-frozen, and not expired at `now`.
    ///
    /// Returns `invalid_err` if `!is_active || is_frozen`, or [`RwaGuardError::KycExpired`]
    /// if `expires_at > 0 && now > expires_at`.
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
