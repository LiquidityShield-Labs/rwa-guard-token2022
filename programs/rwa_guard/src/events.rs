//! On-chain audit events emitted by `rwa_guard` for off-chain indexers and compliance monitoring.

use anchor_lang::prelude::*;

/// Emitted once when a new Token-2022 RWA mint and its `ComplianceConfig` PDA are initialized.
#[event]
pub struct MintInitialized {
    pub mint: Pubkey,
    pub admin: Pubkey,
    pub kyc_registrar: Pubkey,
    pub issuer: Pubkey,
    pub burn_authority: Pubkey,
    pub compliance_officer: Pubkey,
    pub decimals: u8,
}

/// Emitted whenever a wallet's `KycRecord` PDA is created or updated.
#[event]
pub struct KycUpdated {
    pub mint: Pubkey,
    pub wallet: Pubkey,
    pub is_active: bool,
    pub is_frozen: bool,
    pub tier: u8,
    pub expires_at: i64,
}

/// Emitted when `issuer` mints tokens to a KYC-verified recipient.
#[event]
pub struct TokensMinted {
    pub mint: Pubkey,
    pub recipient: Pubkey,
    pub amount: u64,
    pub issuer: Pubkey,
}

/// Emitted when `burn_authority` burns tokens via the `permanent_delegate` PDA.
#[event]
pub struct TokensBurned {
    pub mint: Pubkey,
    pub from_owner: Pubkey,
    pub amount: u64,
    pub burn_authority: Pubkey,
}

/// Emitted when `compliance_officer` atomically seizes tokens into a verified recovery vault.
#[event]
pub struct RegulatorySeize {
    pub mint: Pubkey,
    pub from_owner: Pubkey,
    pub recovery_owner: Pubkey,
    pub amount: u64,
    pub compliance_officer: Pubkey,
}

/// Emitted when `admin` toggles the global emergency pause flag.
#[event]
pub struct PauseStateChanged {
    pub mint: Pubkey,
    pub paused: bool,
    pub admin: Pubkey,
}

/// Emitted when `admin` rotates one or more operational role keys.
#[event]
pub struct RolesRotated {
    pub mint: Pubkey,
    pub admin: Pubkey,
    pub kyc_registrar: Pubkey,
    pub issuer: Pubkey,
    pub burn_authority: Pubkey,
    pub compliance_officer: Pubkey,
}

/// Emitted when `admin` initiates step 1 of a two-step admin ownership transfer.
#[event]
pub struct AdminProposed {
    pub mint: Pubkey,
    pub current_admin: Pubkey,
    pub pending_admin: Pubkey,
}

/// Emitted when `pending_admin` completes step 2 of a two-step admin ownership transfer.
#[event]
pub struct AdminAccepted {
    pub mint: Pubkey,
    pub previous_admin: Pubkey,
    pub new_admin: Pubkey,
}
