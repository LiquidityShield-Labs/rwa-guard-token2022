use anchor_lang::prelude::*;

#[account]
#[derive(InitSpace)]
pub struct ComplianceConfig {
    pub mint: Pubkey,
    pub admin: Pubkey,
    pub kyc_registrar: Pubkey,
    pub issuer: Pubkey,
    pub burn_authority: Pubkey,
    pub compliance_officer: Pubkey,
    pub paused: bool,
    pub config_bump: u8,
    pub mint_auth_bump: u8,
    pub delegate_bump: u8,
}
