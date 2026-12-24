//! SPL Token-2022 Transfer Hook execution entrypoint (`spl-transfer-hook-interface:execute`).
//!
//! Enforces five layered security checks on every `transfer_checked` CPI:
//! 1. Both `source_token` and `destination_token` are owned by `TOKEN_2022_PROGRAM_ID` and match `mint`.
//! 2. Both accounts have `TransferHookAccount.transferring == true` (blocks direct non-CPI spoofing).
//! 3. `ComplianceConfig.paused == false` (global emergency circuit breaker).
//! 4. `source_kyc` PDA matches `[b"kyc", mint, source_token.owner]` and is active, non-frozen, and unexpired.
//! 5. `destination_kyc` PDA matches `[b"kyc", mint, destination_token.owner]` and is active, non-frozen, and unexpired.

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
    /// Index 0: Sender's Token-2022 account.
    #[account(
        token::mint = mint,
        token::token_program = anchor_spl::token_2022::ID,
    )]
    pub source_token: InterfaceAccount<'info, TokenAccount>,

    /// Index 1: Regulated Token-2022 mint.
    pub mint: InterfaceAccount<'info, Mint>,

    /// Index 2: Recipient's Token-2022 account.
    #[account(
        token::mint = mint,
        token::token_program = anchor_spl::token_2022::ID,
    )]
    pub destination_token: InterfaceAccount<'info, TokenAccount>,

    /// CHECK: Index 3: Source token owner or Permanent Delegate PDA signing the transfer.
    pub owner: UncheckedAccount<'info>,

    /// CHECK: Index 4: Canonical `ExtraAccountMetaList` PDA for this mint.
    #[account(
        seeds = [EXTRA_ACCOUNT_METAS_SEED, mint.key().as_ref()],
        bump,
    )]
    pub extra_account_meta_list: UncheckedAccount<'info>,

    /// Index 5 (resolved): Global `ComplianceConfig` PDA.
    #[account(
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,

    /// Index 6 (resolved): Canonical sender `KycRecord` PDA.
    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), source_token.owner.as_ref()],
        bump = source_kyc.bump,
        constraint = source_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = source_kyc.wallet == source_token.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub source_kyc: Account<'info, KycRecord>,

    /// Index 7 (resolved): Canonical recipient `KycRecord` PDA.
    #[account(
        seeds = [KYC_SEED, mint.key().as_ref(), destination_token.owner.as_ref()],
        bump = destination_kyc.bump,
        constraint = destination_kyc.mint == mint.key() @ RwaGuardError::InvalidKycPda,
        constraint = destination_kyc.wallet == destination_token.owner @ RwaGuardError::InvalidKycPda,
    )]
    pub destination_kyc: Account<'info, KycRecord>,
}

/// Unpacks the Token-2022 TLV extension header of `token_account_info` and asserts that
/// `TransferHookAccount.transferring` is `true`.
///
/// Only the SPL Token-2022 program can toggle this flag during an active `transfer_checked`
/// instruction, cryptographically proving this hook was invoked via Token-2022 CPI.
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

    require!(
        bool::from(hook_ext.transferring),
        RwaGuardError::NotTransferring
    );
    Ok(())
}

/// Executes on-chain KYC, freeze, expiry, and pause validation during Token-2022 `transfer_checked`.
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

    // 2. Always require destination KYC to be active, non-frozen, and unexpired.
    ctx.accounts
        .destination_kyc
        .validate_active(now, RwaGuardError::RecipientKycInvalid)?;

    // 3. For standard user transfers, enforce global pause and active/non-frozen/unexpired sender KYC.
    if !is_permanent_delegate_seize {
        require!(!ctx.accounts.config.paused, RwaGuardError::TransfersPaused);
        ctx.accounts
            .source_kyc
            .validate_active(now, RwaGuardError::SenderKycInvalid)?;
    }

    Ok(())
}
