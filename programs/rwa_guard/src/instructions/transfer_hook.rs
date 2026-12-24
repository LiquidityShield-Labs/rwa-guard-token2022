use anchor_lang::prelude::*;
use anchor_spl::token_2022::spl_token_2022::{
    self,
    extension::{
        transfer_hook::TransferHookAccount, BaseStateWithExtensions, PodStateWithExtensions,
    },
    pod::PodAccount,
};
use anchor_spl::token_interface::{Mint, TokenAccount};

use crate::constants::{CONFIG_SEED, EXTRA_ACCOUNT_METAS_SEED, KYC_SEED, PERMANENT_DELEGATE_SEED};
use crate::errors::RwaGuardError;
use crate::state::{ComplianceConfig, KycRecord};

#[derive(Accounts)]
pub struct TransferHookExecute<'info> {
    #[account(
        token::mint = mint,
        token::token_program = anchor_spl::token_2022::ID,
    )]
    pub source_token: InterfaceAccount<'info, TokenAccount>,

    pub mint: InterfaceAccount<'info, Mint>,

    #[account(
        token::mint = mint,
        token::token_program = anchor_spl::token_2022::ID,
    )]
    pub destination_token: InterfaceAccount<'info, TokenAccount>,

    /// CHECK: Source token owner or Permanent Delegate PDA signing the transfer.
    pub owner: UncheckedAccount<'info>,

    /// CHECK: ExtraAccountMetaList PDA for this mint.
    #[account(
        seeds = [EXTRA_ACCOUNT_METAS_SEED, mint.key().as_ref()],
        bump,
    )]
    pub extra_account_meta_list: UncheckedAccount<'info>,

    #[account(
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,

    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), source_token.owner.as_ref()],
        bump = source_kyc.bump,
        constraint = source_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = source_kyc.wallet == source_token.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub source_kyc: Account<'info, KycRecord>,

    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), destination_token.owner.as_ref()],
        bump = destination_kyc.bump,
        constraint = destination_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = destination_kyc.wallet == destination_token.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub destination_kyc: Account<'info, KycRecord>,
}

fn assert_is_transferring(token_account_info: &AccountInfo) -> Result<()> {
    require_keys_eq!(
        *token_account_info.owner,
        spl_token_2022::ID,
        RwaGuardError::InvalidTokenAccount
    );

    let data = token_account_info.try_borrow_data()?;
    let state = PodStateWithExtensions::<PodAccount>::unpack(&data)
        .map_err(|_| RwaGuardError::InvalidTokenAccount)?;
    let hook_ext = state
        .get_extension::<TransferHookAccount>()
        .map_err(|_| RwaGuardError::NotTransferring)?;

    require!(bool::from(hook_ext.transferring), RwaGuardError::NotTransferring);
    Ok(())
}

pub fn handler(ctx: Context<TransferHookExecute>, _amount: u64) -> Result<()> {
    // 1. Strictly verify this instruction was invoked via CPI from Token-2022 during
    //    an active transfer_checked. Blocks direct non-CPI spoofing calls.
    assert_is_transferring(&ctx.accounts.source_token.to_account_info())?;
    assert_is_transferring(&ctx.accounts.destination_token.to_account_info())?;

    let now = Clock::get()?.unix_timestamp;
    let mint_key = ctx.accounts.mint.key();
    let (permanent_delegate_pda, _) =
        Pubkey::find_program_address(&[PERMANENT_DELEGATE_SEED, mint_key.as_ref()], &crate::ID);

    let is_permanent_delegate_seize = ctx.accounts.owner.key() == permanent_delegate_pda;

    // 2. Always require destination KYC to be active, non-frozen, and unexpired —
    //    even during regulatory seize (recovery vault must be KYC-verified).
    ctx.accounts
        .destination_kyc
        .validate_active(now, RwaGuardError::RecipientKycInvalid)?;

    // 3. For standard user transfers (including self-transfers), enforce global pause
    //    and active, non-frozen, unexpired sender KYC.
    if !is_permanent_delegate_seize {
        require!(!ctx.accounts.config.paused, RwaGuardError::TransfersPaused);
        ctx.accounts
            .source_kyc
            .validate_active(now, RwaGuardError::SenderKycInvalid)?;
    }

    Ok(())
}
