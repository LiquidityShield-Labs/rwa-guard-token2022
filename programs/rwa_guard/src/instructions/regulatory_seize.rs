use anchor_lang::prelude::*;
use anchor_spl::token_2022::{burn, mint_to, Burn, MintTo, Token2022};
use anchor_spl::token_interface::{Mint, TokenAccount};

use crate::constants::{CONFIG_SEED, KYC_SEED, MINT_AUTHORITY_SEED, PERMANENT_DELEGATE_SEED};
use crate::errors::RwaGuardError;
use crate::events::RegulatorySeize as RegulatorySeizeEvent;
use crate::state::{ComplianceConfig, KycRecord};

#[derive(Accounts)]
pub struct RegulatorySeize<'info> {
    #[account(
        constraint = compliance_officer.key() == config.compliance_officer @ RwaGuardError::UnauthorizedComplianceOfficer
    )]
    pub compliance_officer: Signer<'info>,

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

    /// CHECK: PDA configured as Token-2022 Permanent Delegate.
    #[account(
        seeds = [PERMANENT_DELEGATE_SEED, mint.key().as_ref()],
        bump = config.delegate_bump,
    )]
    pub permanent_delegate: UncheckedAccount<'info>,

    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub from_token_account: InterfaceAccount<'info, TokenAccount>,

    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub recovery_token_account: InterfaceAccount<'info, TokenAccount>,

    /// Source KYC record (retained for audit traceability).
    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), from_token_account.owner.as_ref()],
        bump = from_kyc.bump,
        constraint = from_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = from_kyc.wallet == from_token_account.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub from_kyc: Account<'info, KycRecord>,

    /// Destination recovery vault KYC record — MUST be active, non-frozen, and unexpired.
    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), recovery_token_account.owner.as_ref()],
        bump = recovery_kyc.bump,
        constraint = recovery_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = recovery_kyc.wallet == recovery_token_account.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub recovery_kyc: Account<'info, KycRecord>,

    pub token_program: Program<'info, Token2022>,
}

pub fn handler(ctx: Context<RegulatorySeize>, amount: u64) -> Result<()> {
    require!(amount > 0, RwaGuardError::ZeroAmount);

    // Explicitly enforce that the destination recovery vault has an active, non-frozen,
    // unexpired KYC record before moving funds.
    let now = Clock::get()?.unix_timestamp;
    ctx.accounts
        .recovery_kyc
        .validate_active(now, RwaGuardError::RecoveryVaultKycInvalid)?;

    // Note on Solana CPI reentrancy:
    // Because rwa_guard is also the Token-2022 Transfer Hook program for this mint,
    // calling Token-2022::transfer_checked from inside rwa_guard triggers A -> B -> A
    // reentrancy, which the Solana runtime forbids.
    // To execute an atomic regulatory recovery within a single program without reentrancy,
    // we burn `amount` via the permanent_delegate PDA and immediately re-mint `amount`
    // into the verified recovery vault via the mint_authority PDA (net supply delta = 0).
    let mint_key = ctx.accounts.mint.key();
    let delegate_seeds: &[&[&[u8]]] = &[&[
        PERMANENT_DELEGATE_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.delegate_bump],
    ]];
    let mint_auth_seeds: &[&[&[u8]]] = &[&[
        MINT_AUTHORITY_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.mint_auth_bump],
    ]];

    burn(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Burn {
                mint: ctx.accounts.mint.to_account_info(),
                from: ctx.accounts.from_token_account.to_account_info(),
                authority: ctx.accounts.permanent_delegate.to_account_info(),
            },
            delegate_seeds,
        ),
        amount,
    )?;

    mint_to(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.recovery_token_account.to_account_info(),
                authority: ctx.accounts.mint_authority.to_account_info(),
            },
            mint_auth_seeds,
        ),
        amount,
    )?;

    emit!(RegulatorySeizeEvent {
        mint: mint_key,
        from_owner: ctx.accounts.from_token_account.owner,
        recovery_owner: ctx.accounts.recovery_token_account.owner,
        amount,
        compliance_officer: ctx.accounts.compliance_officer.key(),
    });

    Ok(())
}
