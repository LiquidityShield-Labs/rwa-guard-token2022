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

    pub fn initialize_mint(
        ctx: Context<InitializeMint>,
        args: InitializeMintArgs,
    ) -> Result<()> {
        instructions::initialize_mint::handler(ctx, args)
    }

    pub fn initialize_extra_account_meta_list(
        ctx: Context<InitializeExtraAccountMetaList>,
    ) -> Result<()> {
        instructions::init_extra_metas::handler(ctx)
    }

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

    pub fn set_paused(ctx: Context<GovernanceAction>, paused: bool) -> Result<()> {
        instructions::governance::handler_set_paused(ctx, paused)
    }

    pub fn rotate_roles(ctx: Context<GovernanceAction>, args: RotateRolesArgs) -> Result<()> {
        instructions::governance::handler_rotate_roles(ctx, args)
    }

    pub fn mint_to_verified(ctx: Context<MintToVerified>, amount: u64) -> Result<()> {
        instructions::mint_tokens::handler(ctx, amount)
    }

    pub fn permissioned_burn(ctx: Context<PermissionedBurn>, amount: u64) -> Result<()> {
        instructions::permissioned_burn::handler(ctx, amount)
    }

    pub fn regulatory_seize(ctx: Context<RegulatorySeize>, amount: u64) -> Result<()> {
        instructions::regulatory_seize::handler(ctx, amount)
    }

    #[instruction(discriminator = ExecuteInstruction::SPL_DISCRIMINATOR_SLICE)]
    pub fn transfer_hook_execute(ctx: Context<TransferHookExecute>, amount: u64) -> Result<()> {
        instructions::transfer_hook::handler(ctx, amount)
    }
}
