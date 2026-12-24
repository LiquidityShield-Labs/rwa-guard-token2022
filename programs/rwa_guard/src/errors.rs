//! Custom Anchor error codes for `rwa_guard` compliance, RBAC, and Transfer Hook checks.

use anchor_lang::prelude::*;

#[error_code]
pub enum RwaGuardError {
    /// Signer does not match `ComplianceConfig::admin`.
    #[msg("Caller is not the configured governance admin")]
    UnauthorizedAdmin,

    /// Signer does not match `ComplianceConfig::kyc_registrar`.
    #[msg("Caller is not the configured KYC registrar")]
    UnauthorizedKycRegistrar,

    /// Signer does not match `ComplianceConfig::issuer`.
    #[msg("Caller is not the configured token issuer")]
    UnauthorizedIssuer,

    /// Signer does not match `ComplianceConfig::burn_authority`.
    #[msg("Caller is not the configured burn authority")]
    UnauthorizedBurner,

    /// Signer does not match `ComplianceConfig::compliance_officer`.
    #[msg("Caller is not the configured compliance officer")]
    UnauthorizedComplianceOfficer,

    /// Global emergency pause is enabled (`ComplianceConfig::paused == true`).
    #[msg("Token transfers and minting are globally paused")]
    TransfersPaused,

    /// Sender's `KycRecord` is either inactive (`!is_active`) or frozen (`is_frozen`).
    #[msg("Sender KYC record is inactive or frozen")]
    SenderKycInvalid,

    /// Recipient's `KycRecord` is either inactive (`!is_active`) or frozen (`is_frozen`).
    #[msg("Recipient KYC record is inactive or frozen")]
    RecipientKycInvalid,

    /// `Clock::unix_timestamp` is strictly greater than `KycRecord::expires_at`.
    #[msg("KYC record has expired")]
    KycExpired,

    /// `transfer_hook_execute` was called directly outside an active Token-2022 `transfer_checked` CPI.
    #[msg("Transfer hook called outside an active Token-2022 transfer CPI")]
    NotTransferring,

    /// Supplied `KycRecord` PDA does not match the canonical `[b"kyc", mint, owner]` derivation.
    #[msg("Provided KYC PDA does not match expected seeds or mint")]
    InvalidKycPda,

    /// Supplied token account is not owned by Token-2022 or does not match the mint.
    #[msg("Token account does not belong to the expected Token-2022 mint")]
    InvalidTokenAccount,

    /// Supplied token amount is zero on mint, burn, or regulatory seize.
    #[msg("Amount must be greater than zero")]
    ZeroAmount,

    /// Destination recovery vault in `regulatory_seize` does not have an active, non-frozen, unexpired KYC record.
    #[msg("Recovery destination vault must have an active, non-frozen KYC record")]
    RecoveryVaultKycInvalid,

    /// Role pubkey or KYC target wallet was set to `Pubkey::default()` (`11111111111111111111111111111111`).
    #[msg("Pubkey cannot be the default/zero address")]
    ZeroPubkey,

    /// Negative Unix timestamp supplied for `KycRecord::expires_at` (`0` = no expiry, `> 0` = expiry timestamp).
    #[msg("KYC expiry timestamp cannot be negative")]
    InvalidExpiry,

    /// `accept_admin` called when no pending admin nomination exists.
    #[msg("No pending admin transfer has been proposed")]
    NoPendingAdmin,

    /// `accept_admin` signer does not match `ComplianceConfig::pending_admin`.
    #[msg("Caller does not match the proposed pending admin")]
    PendingAdminMismatch,

    /// `regulatory_seize` source and recovery token accounts must be distinct.
    #[msg("Source and recovery token accounts must be distinct")]
    SameAccountSeize,
}
