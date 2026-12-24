use anchor_lang::prelude::*;
use anchor_spl::token_2022::{mint_to, MintTo, Token2022};
use anchor_spl::token_interface::{Mint, TokenAccount};

use crate::constants::{CONFIG_SEED, KYC_SEED, MINT_AUTHORITY_SEED};
use crate::errors::RwaGuardError;
use crate::events::TokensMinted;
use crate::state::{ComplianceConfig, KycRecord};

#[derive(Accounts)]
pub struct MintToVerified<'info> {
    #[account(
        constraint = issuer.key() == config.issuer @ RwaGuardError::UnauthorizedIssuer
    )]
    pub issuer: Signer<'info>,

    #[account(mut)]
    pub mint: InterfaceAccount<'info, Mint>,

    #[account(
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,

    /// CHECK: PDA configured as Token-2022 Mint Authority.
    #[account(
        seeds = [MINT_AUTHORITY_SEED, mint.key().as_ref()],
        bump = config.mint_auth_bump,
    )]
    pub mint_authority: UncheckedAccount<'info>,

    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub recipient_token_account: InterfaceAccount<'info, TokenAccount>,

    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), recipient_token_account.owner.as_ref()],
        bump = recipient_kyc.bump,
        constraint = recipient_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = recipient_kyc.wallet == recipient_token_account.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub recipient_kyc: Account<'info, KycRecord>,

    pub token_program: Program<'info, Token2022>,
}

pub fn handler(ctx: Context<MintToVerified>, amount: u64) -> Result<()> {
    require!(amount > 0, RwaGuardError::ZeroAmount);
    require!(!ctx.accounts.config.paused, RwaGuardError::TransfersPaused);

    let now = Clock::get()?.unix_timestamp;
    ctx.accounts
        .recipient_kyc
        .validate_active(now, RwaGuardError::RecipientKycInvalid)?;

    let mint_key = ctx.accounts.mint.key();
    let signer_seeds: &[&[&[u8]]] = &[&[
        MINT_AUTHORITY_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.mint_auth_bump],
    ]];

    mint_to(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.recipient_token_account.to_account_info(),
                authority: ctx.accounts.mint_authority.to_account_info(),
            },
            signer_seeds,
        ),
        amount,
    )?;

    emit!(TokensMinted {
        mint: mint_key,
        recipient: ctx.accounts.recipient_token_account.owner,
        amount,
        issuer: ctx.accounts.issuer.key(),
    });

    Ok(())
}
