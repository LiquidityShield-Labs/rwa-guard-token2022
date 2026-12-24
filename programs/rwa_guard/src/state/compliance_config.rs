//! Global compliance configuration and strict RBAC role registry for a Token-2022 RWA mint.

use anchor_lang::prelude::*;

/// Per-mint governance and role-separation state account.
///
/// **PDA Seeds:** `[b"config", mint.key().as_ref()]`
///
/// **Security Invariants:**
/// - None of the 5 role keys may be `Pubkey::default()`.
/// - `admin` ownership can only be transferred via a two-step `propose_admin` -> `accept_admin` handshake.
/// - Raw Token-2022 Mint Authority and Permanent Delegate privileges are held exclusively by
///   zero-data PDAs (`mint_authority`, `permanent_delegate`), never by EOAs.
#[account]
#[derive(InitSpace)]
pub struct ComplianceConfig {
    /// Associated Token-2022 mint address.
    pub mint: Pubkey,
    /// Governance admin (can pause/unpause, rotate operational roles, and propose new admin).
    pub admin: Pubkey,
    /// Pending admin nominated via `propose_admin`; must sign `accept_admin` to finalize transfer.
    pub pending_admin: Option<Pubkey>,
    /// KYC registrar (exclusively authorized to create/update `KycRecord` PDAs).
    pub kyc_registrar: Pubkey,
    /// Token issuer (exclusively authorized to call `mint_to_verified`).
    pub issuer: Pubkey,
    /// Burn authority (exclusively authorized to call `permissioned_burn`).
    pub burn_authority: Pubkey,
    /// Compliance officer (exclusively authorized to call `regulatory_seize`).
    pub compliance_officer: Pubkey,
    /// Emergency circuit breaker halting user transfers and minting when `true`.
    pub paused: bool,
    /// Canonical bump seed for this `ComplianceConfig` PDA.
    pub config_bump: u8,
    /// Canonical bump seed for the `mint_authority` PDA.
    pub mint_auth_bump: u8,
    /// Canonical bump seed for the `permanent_delegate` PDA.
    pub delegate_bump: u8,
}
