//! # `rwa_guard` — Institutional RWA Compliance Controller & Token-2022 Transfer Hook
//!
//! Reference Anchor + SPL Token-2022 program implementing:
//! - **Transfer Hook (`spl-transfer-hook-interface`)**: On-chain KYC/Whitelist, freeze, expiry,
//!   and global pause enforcement with strict `TransferHookAccount.transferring` CPI verification.
//! - **Permanent Delegate**: PDA-controlled atomic regulatory recovery (`regulatory_seize`) and
//!   issuer redemption (`permissioned_burn`) with strict 5-role RBAC separation.
//! - **Two-Step Governance**: Safe `propose_admin` -> `accept_admin` ownership transfer and
//!   zero-pubkey guards across all role assignments.

#![allow(unexpected_cfgs, deprecated)]

use anchor_lang::prelude::*;
use spl_discriminator::SplDiscriminate;
use spl_transfer_hook_interface::instruction::ExecuteInstruction;

pub mod constants;
pub mod errors;
pub mod events;
pub mod instructions;
pub mod state;

use instructions::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod rwa_guard {
    use super::*;

    /// Initializes a new Token-2022 Mint with `TransferHook` + `PermanentDelegate` extensions
    /// and creates its `ComplianceConfig` PDA.
    pub fn initialize_mint(ctx: Context<InitializeMint>, args: InitializeMintArgs) -> Result<()> {
        instructions::initialize_mint::handler(ctx, args)
    }

    /// Initializes the canonical `ExtraAccountMetaList` PDA for Transfer Hook account resolution.
    pub fn initialize_extra_account_meta_list(
        ctx: Context<InitializeExtraAccountMetaList>,
    ) -> Result<()> {
        instructions::init_extra_metas::handler(ctx)
    }

    /// Creates or updates a wallet's `KycRecord` PDA (`kyc_registrar` only).
    pub fn upsert_kyc(
        ctx: Context<UpsertKyc>,
        wallet: Pubkey,
        is_active: bool,
        is_frozen: bool,
        tier: u8,
        expires_at: i64,
    ) -> Result<()> {
        instructions::kyc_admin::handler_upsert(ctx, wallet, is_active, is_frozen, tier, expires_at)
    }

    /// Toggles the global emergency pause flag (`admin` only).
    pub fn set_paused(ctx: Context<GovernanceAction>, paused: bool) -> Result<()> {
        instructions::governance::handler_set_paused(ctx, paused)
    }

    /// Rotates operational role keys (`admin` only; rejects `Pubkey::default()`).
    pub fn rotate_roles(ctx: Context<GovernanceAction>, args: RotateRolesArgs) -> Result<()> {
        instructions::governance::handler_rotate_roles(ctx, args)
    }

    /// Step 1 of two-step admin ownership transfer (`admin` only).
    pub fn propose_admin(ctx: Context<GovernanceAction>, new_admin: Pubkey) -> Result<()> {
        instructions::governance::handler_propose_admin(ctx, new_admin)
    }

    /// Step 2 of two-step admin ownership transfer (`pending_admin` only).
    pub fn accept_admin(ctx: Context<AcceptAdmin>) -> Result<()> {
        instructions::governance::handler_accept_admin(ctx)
    }

    /// Mints tokens to a KYC-verified recipient (`issuer` only).
    pub fn mint_to_verified(ctx: Context<MintToVerified>, amount: u64) -> Result<()> {
        instructions::mint_tokens::handler(ctx, amount)
    }

    /// Burns tokens from any account via the `permanent_delegate` PDA (`burn_authority` only).
    pub fn permissioned_burn(ctx: Context<PermissionedBurn>, amount: u64) -> Result<()> {
        instructions::permissioned_burn::handler(ctx, amount)
    }

    /// Atomically seizes tokens into a KYC-verified recovery vault (`compliance_officer` only).
    pub fn regulatory_seize(ctx: Context<RegulatorySeize>, amount: u64) -> Result<()> {
        instructions::regulatory_seize::handler(ctx, amount)
    }

    /// SPL Token-2022 Transfer Hook CPI entrypoint (`spl-transfer-hook-interface:execute`).
    #[instruction(discriminator = ExecuteInstruction::SPL_DISCRIMINATOR_SLICE)]
    pub fn transfer_hook_execute(ctx: Context<TransferHookExecute>, amount: u64) -> Result<()> {
        instructions::transfer_hook::handler(ctx, amount)
    }
}
