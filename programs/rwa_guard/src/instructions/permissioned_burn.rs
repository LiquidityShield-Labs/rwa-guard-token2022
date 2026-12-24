//! Burn-authority-only redemption/burn instruction signing via the `permanent_delegate` PDA.

use anchor_lang::prelude::*;
use anchor_spl::token_2022::{burn, Burn, Token2022};
use anchor_spl::token_interface::{Mint, TokenAccount};

use crate::constants::{CONFIG_SEED, PERMANENT_DELEGATE_SEED};
use crate::errors::RwaGuardError;
use crate::events::TokensBurned;
use crate::state::ComplianceConfig;

#[derive(Accounts)]
pub struct PermissionedBurn<'info> {
    /// Configured `burn_authority` signer (only role permitted to execute delegate burns).
    #[account(
        constraint = burn_authority.key() == config.burn_authority @ RwaGuardError::UnauthorizedBurner
    )]
    pub burn_authority: Signer<'info>,

    /// Associated Token-2022 mint.
    #[account(mut)]
    pub mint: InterfaceAccount<'info, Mint>,

    /// Global compliance configuration PDA.
    #[account(
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,

    /// CHECK: Zero-data PDA configured as Token-2022 Permanent Delegate.
    #[account(
        seeds = [PERMANENT_DELEGATE_SEED, mint.key().as_ref()],
        bump = config.delegate_bump,
    )]
    pub permanent_delegate: UncheckedAccount<'info>,

    /// Token-2022 account from which tokens will be burned.
    #[account(
        mut,
        token::mint = mint,
        token::token_program = token_program,
    )]
    pub from_token_account: InterfaceAccount<'info, TokenAccount>,

    pub token_program: Program<'info, Token2022>,
}

/// Burns `amount` tokens from `from_token_account` using the `permanent_delegate` PDA.
///
/// Enforces `amount > 0` ([`RwaGuardError::ZeroAmount`]).
pub fn handler(ctx: Context<PermissionedBurn>, amount: u64) -> Result<()> {
    require!(amount > 0, RwaGuardError::ZeroAmount);

    let mint_key = ctx.accounts.mint.key();
    let signer_seeds: &[&[&[u8]]] = &[&[
        PERMANENT_DELEGATE_SEED,
        mint_key.as_ref(),
        &[ctx.accounts.config.delegate_bump],
    ]];

    burn(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Burn {
                mint: ctx.accounts.mint.to_account_info(),
                from: ctx.accounts.from_token_account.to_account_info(),
                authority: ctx.accounts.permanent_delegate.to_account_info(),
            },
            signer_seeds,
        ),
        amount,
    )?;

    emit!(TokensBurned {
        mint: mint_key,
        from_owner: ctx.accounts.from_token_account.owner,
        amount,
        burn_authority: ctx.accounts.burn_authority.key(),
    });

    Ok(())
}
