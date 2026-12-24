//! Governance instructions: emergency pause circuit breaker, operational role rotation,
//! and two-step admin ownership transfer (`propose_admin` -> `accept_admin`).

use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;

use crate::constants::CONFIG_SEED;
use crate::errors::RwaGuardError;
use crate::events::{AdminAccepted, AdminProposed, PauseStateChanged, RolesRotated};
use crate::state::ComplianceConfig;

#[derive(Accounts)]
pub struct GovernanceAction<'info> {
    /// Current governance admin signer.
    #[account(
        constraint = admin.key() == config.admin @ RwaGuardError::UnauthorizedAdmin
    )]
    pub admin: Signer<'info>,

    /// Associated Token-2022 mint.
    pub mint: InterfaceAccount<'info, Mint>,

    /// Global compliance configuration PDA.
    #[account(
        mut,
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,
}

#[derive(Accounts)]
pub struct AcceptAdmin<'info> {
    /// Proposed pending admin accepting ownership.
    pub new_admin: Signer<'info>,

    /// Associated Token-2022 mint.
    pub mint: InterfaceAccount<'info, Mint>,

    /// Global compliance configuration PDA.
    #[account(
        mut,
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,
}

/// Optional updates to operational role keys. Admin transfer is intentionally excluded
/// and must use the two-step `propose_admin` -> `accept_admin` flow to prevent bricking.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct RotateRolesArgs {
    pub new_kyc_registrar: Option<Pubkey>,
    pub new_issuer: Option<Pubkey>,
    pub new_burn_authority: Option<Pubkey>,
    pub new_compliance_officer: Option<Pubkey>,
}

/// Toggles the global emergency pause flag.
pub fn handler_set_paused(ctx: Context<GovernanceAction>, paused: bool) -> Result<()> {
    let config = &mut ctx.accounts.config;
    config.paused = paused;

    emit!(PauseStateChanged {
        mint: config.mint,
        paused,
        admin: ctx.accounts.admin.key(),
    });

    Ok(())
}

/// Rotates one or more operational role keys, rejecting `Pubkey::default()` on every supplied key.
pub fn handler_rotate_roles(ctx: Context<GovernanceAction>, args: RotateRolesArgs) -> Result<()> {
    let config = &mut ctx.accounts.config;

    if let Some(v) = args.new_kyc_registrar {
        require!(v != Pubkey::default(), RwaGuardError::ZeroPubkey);
        config.kyc_registrar = v;
    }
    if let Some(v) = args.new_issuer {
        require!(v != Pubkey::default(), RwaGuardError::ZeroPubkey);
        config.issuer = v;
    }
    if let Some(v) = args.new_burn_authority {
        require!(v != Pubkey::default(), RwaGuardError::ZeroPubkey);
        config.burn_authority = v;
    }
    if let Some(v) = args.new_compliance_officer {
        require!(v != Pubkey::default(), RwaGuardError::ZeroPubkey);
        config.compliance_officer = v;
    }

    emit!(RolesRotated {
        mint: config.mint,
        admin: config.admin,
        kyc_registrar: config.kyc_registrar,
        issuer: config.issuer,
        burn_authority: config.burn_authority,
        compliance_officer: config.compliance_officer,
    });

    Ok(())
}

/// Step 1 of two-step admin transfer: nominates `new_admin` as `config.pending_admin`.
pub fn handler_propose_admin(ctx: Context<GovernanceAction>, new_admin: Pubkey) -> Result<()> {
    require!(new_admin != Pubkey::default(), RwaGuardError::ZeroPubkey);

    let config = &mut ctx.accounts.config;
    config.pending_admin = Some(new_admin);

    emit!(AdminProposed {
        mint: config.mint,
        current_admin: config.admin,
        pending_admin: new_admin,
    });

    Ok(())
}

/// Step 2 of two-step admin transfer: `pending_admin` signs to finalize ownership transfer.
pub fn handler_accept_admin(ctx: Context<AcceptAdmin>) -> Result<()> {
    let config = &mut ctx.accounts.config;
    let pending = config.pending_admin.ok_or(RwaGuardError::NoPendingAdmin)?;
    require_keys_eq!(
        ctx.accounts.new_admin.key(),
        pending,
        RwaGuardError::PendingAdminMismatch
    );

    let previous_admin = config.admin;
    config.admin = pending;
    config.pending_admin = None;

    emit!(AdminAccepted {
        mint: config.mint,
        previous_admin,
        new_admin: config.admin,
    });

    Ok(())
}
