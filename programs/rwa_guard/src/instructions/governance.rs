use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;

use crate::constants::CONFIG_SEED;
use crate::errors::RwaGuardError;
use crate::events::{PauseStateChanged, RolesRotated};
use crate::state::ComplianceConfig;

#[derive(Accounts)]
pub struct GovernanceAction<'info> {
    #[account(
        constraint = admin.key() == config.admin @ RwaGuardError::UnauthorizedAdmin
    )]
    pub admin: Signer<'info>,

    pub mint: InterfaceAccount<'info, Mint>,

    #[account(
        mut,
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct RotateRolesArgs {
    pub new_admin: Option<Pubkey>,
    pub new_kyc_registrar: Option<Pubkey>,
    pub new_issuer: Option<Pubkey>,
    pub new_burn_authority: Option<Pubkey>,
    pub new_compliance_officer: Option<Pubkey>,
}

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

pub fn handler_rotate_roles(
    ctx: Context<GovernanceAction>,
    args: RotateRolesArgs,
) -> Result<()> {
    let config = &mut ctx.accounts.config;
    if let Some(v) = args.new_admin {
        config.admin = v;
    }
    if let Some(v) = args.new_kyc_registrar {
        config.kyc_registrar = v;
    }
    if let Some(v) = args.new_issuer {
        config.issuer = v;
    }
    if let Some(v) = args.new_burn_authority {
        config.burn_authority = v;
    }
    if let Some(v) = args.new_compliance_officer {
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
