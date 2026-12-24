use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;

use crate::constants::{CONFIG_SEED, KYC_SEED};
use crate::errors::RwaGuardError;
use crate::events::KycUpdated;
use crate::state::{ComplianceConfig, KycRecord};

#[derive(Accounts)]
#[instruction(wallet: Pubkey)]
pub struct UpsertKyc<'info> {
    #[account(
        mut,
        constraint = kyc_registrar.key() == config.kyc_registrar @ RwaGuardError::UnauthorizedKycRegistrar
    )]
    pub kyc_registrar: Signer<'info>,

    pub mint: InterfaceAccount<'info, Mint>,

    #[account(
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,

    #[account(
        init_if_needed,
        payer = kyc_registrar,
        space = 8 + KycRecord::INIT_SPACE,
        seeds = [KYC_SEED, mint.key().as_ref(), wallet.as_ref()],
        bump,
    )]
    pub kyc_record: Account<'info, KycRecord>,

    pub system_program: Program<'info, System>,
}

pub fn handler_upsert(
    ctx: Context<UpsertKyc>,
    wallet: Pubkey,
    is_active: bool,
    is_frozen: bool,
    tier: u8,
    expires_at: i64,
) -> Result<()> {
    let record = &mut ctx.accounts.kyc_record;
    record.mint = ctx.accounts.mint.key();
    record.wallet = wallet;
    record.is_active = is_active;
    record.is_frozen = is_frozen;
    record.tier = tier;
    record.expires_at = expires_at;
    record.bump = ctx.bumps.kyc_record;

    emit!(KycUpdated {
        mint: record.mint,
        wallet: record.wallet,
        is_active: record.is_active,
        is_frozen: record.is_frozen,
        tier: record.tier,
        expires_at: record.expires_at,
    });

    Ok(())
}
