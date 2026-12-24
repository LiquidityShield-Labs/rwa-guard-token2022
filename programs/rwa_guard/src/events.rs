use anchor_lang::prelude::*;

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

#[event]
pub struct KycUpdated {
    pub mint: Pubkey,
    pub wallet: Pubkey,
    pub is_active: bool,
    pub is_frozen: bool,
    pub tier: u8,
    pub expires_at: i64,
}

#[event]
pub struct TokensMinted {
    pub mint: Pubkey,
    pub recipient: Pubkey,
    pub amount: u64,
    pub issuer: Pubkey,
}

#[event]
pub struct TokensBurned {
    pub mint: Pubkey,
    pub from_owner: Pubkey,
    pub amount: u64,
    pub burn_authority: Pubkey,
}

#[event]
pub struct RegulatorySeize {
    pub mint: Pubkey,
    pub from_owner: Pubkey,
    pub recovery_owner: Pubkey,
    pub amount: u64,
    pub compliance_officer: Pubkey,
}

#[event]
pub struct PauseStateChanged {
    pub mint: Pubkey,
    pub paused: bool,
    pub admin: Pubkey,
}

#[event]
pub struct RolesRotated {
    pub mint: Pubkey,
    pub admin: Pubkey,
    pub kyc_registrar: Pubkey,
    pub issuer: Pubkey,
    pub burn_authority: Pubkey,
    pub compliance_officer: Pubkey,
}
