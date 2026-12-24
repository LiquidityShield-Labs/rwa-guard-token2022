//! Initializes a Token-2022 RWA Mint with `TransferHook` + `PermanentDelegate` extensions
//! and persists its [`ComplianceConfig`] PDA.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_lang::system_program::{create_account, CreateAccount};
use anchor_spl::token_2022::spl_token_2022::{
    self,
    extension::{transfer_hook, ExtensionType},
    state::Mint as SplMint,
};
use anchor_spl::token_2022::Token2022;

use crate::constants::{CONFIG_SEED, MINT_AUTHORITY_SEED, PERMANENT_DELEGATE_SEED};
use crate::errors::RwaGuardError;
use crate::events::MintInitialized;
use crate::state::ComplianceConfig;

/// Parameters required to initialize a regulated Token-2022 RWA mint.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct InitializeMintArgs {
    /// Decimal precision for the Token-2022 mint (e.g. `6` for institutional stable/RWA units).
    pub decimals: u8,
    /// Non-zero pubkey authorized to manage `KycRecord` PDAs.
    pub kyc_registrar: Pubkey,
    /// Non-zero pubkey authorized to mint tokens to KYC-verified wallets.
    pub issuer: Pubkey,
    /// Non-zero pubkey authorized to execute `permissioned_burn`.
    pub burn_authority: Pubkey,
    /// Non-zero pubkey authorized to execute `regulatory_seize`.
    pub compliance_officer: Pubkey,
}

#[derive(Accounts)]
pub struct InitializeMint<'info> {
    /// Initial governance admin and rent payer.
    #[account(mut)]
    pub admin: Signer<'info>,

    /// Fresh keypair for the new Token-2022 Mint account.
    #[account(mut)]
    pub mint: Signer<'info>,

    /// Global compliance configuration PDA for this mint.
    #[account(
        init,
        payer = admin,
        space = 8 + ComplianceConfig::INIT_SPACE,
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump,
    )]
    pub config: Account<'info, ComplianceConfig>,

    /// CHECK: Zero-data PDA configured as the Token-2022 Mint Authority.
    #[account(
        seeds = [MINT_AUTHORITY_SEED, mint.key().as_ref()],
        bump,
    )]
    pub mint_authority: UncheckedAccount<'info>,

    /// CHECK: Zero-data PDA configured as the Token-2022 Permanent Delegate.
    #[account(
        seeds = [PERMANENT_DELEGATE_SEED, mint.key().as_ref()],
        bump,
    )]
    pub permanent_delegate: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token2022>,
    pub system_program: Program<'info, System>,
}

/// Allocates the Token-2022 mint account, initializes extensions *before* `initialize_mint2`
/// (as required by Token-2022 TLV layout rules), and writes [`ComplianceConfig`].
pub fn handler(ctx: Context<InitializeMint>, args: InitializeMintArgs) -> Result<()> {
    // Reject zero/default pubkeys on all role assignments.
    require!(
        args.kyc_registrar != Pubkey::default()
            && args.issuer != Pubkey::default()
            && args.burn_authority != Pubkey::default()
            && args.compliance_officer != Pubkey::default(),
        RwaGuardError::ZeroPubkey
    );

    let extensions = [
        ExtensionType::TransferHook,
        ExtensionType::PermanentDelegate,
    ];
    let space = ExtensionType::try_calculate_account_len::<SplMint>(&extensions)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let lamports = Rent::get()?.minimum_balance(space);

    // 1. Allocate the Token-2022 Mint account owned by Token-2022.
    create_account(
        CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            CreateAccount {
                from: ctx.accounts.admin.to_account_info(),
                to: ctx.accounts.mint.to_account_info(),
            },
        ),
        lamports,
        space as u64,
        ctx.accounts.token_program.key,
    )?;

    // 2. Initialize TransferHook extension pointing immutably (`authority = None`) to this program.
    let init_hook_ix = transfer_hook::instruction::initialize(
        ctx.accounts.token_program.key,
        ctx.accounts.mint.key,
        None,
        Some(crate::ID),
    )?;
    invoke(&init_hook_ix, &[ctx.accounts.mint.to_account_info()])?;

    // 3. Initialize PermanentDelegate extension pointing to the `permanent_delegate` PDA.
    let init_delegate_ix = spl_token_2022::instruction::initialize_permanent_delegate(
        ctx.accounts.token_program.key,
        ctx.accounts.mint.key,
        ctx.accounts.permanent_delegate.key,
    )?;
    invoke(&init_delegate_ix, &[ctx.accounts.mint.to_account_info()])?;

    // 4. Initialize the Mint itself with `mint_authority` PDA and no raw EOA freeze authority.
    let init_mint_ix = spl_token_2022::instruction::initialize_mint2(
        ctx.accounts.token_program.key,
        ctx.accounts.mint.key,
        ctx.accounts.mint_authority.key,
        None,
        args.decimals,
    )?;
    invoke(&init_mint_ix, &[ctx.accounts.mint.to_account_info()])?;

    // 5. Persist ComplianceConfig with strict role separation and no pending admin.
    let config = &mut ctx.accounts.config;
    config.mint = ctx.accounts.mint.key();
    config.admin = ctx.accounts.admin.key();
    config.pending_admin = None;
    config.kyc_registrar = args.kyc_registrar;
    config.issuer = args.issuer;
    config.burn_authority = args.burn_authority;
    config.compliance_officer = args.compliance_officer;
    config.paused = false;
    config.config_bump = ctx.bumps.config;
    config.mint_auth_bump = ctx.bumps.mint_authority;
    config.delegate_bump = ctx.bumps.permanent_delegate;

    emit!(MintInitialized {
        mint: config.mint,
        admin: config.admin,
        kyc_registrar: config.kyc_registrar,
        issuer: config.issuer,
        burn_authority: config.burn_authority,
        compliance_officer: config.compliance_officer,
        decimals: args.decimals,
    });

    Ok(())
}
