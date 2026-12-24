use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;
use spl_tlv_account_resolution::{
    account::ExtraAccountMeta,
    seeds::Seed,
    state::ExtraAccountMetaList,
};

use crate::constants::{
    CONFIG_SEED, EXTRA_ACCOUNT_METAS_SEED, KYC_SEED, PUBKEY_LEN, TOKEN_ACCOUNT_OWNER_OFFSET,
};
use crate::errors::RwaGuardError;
use crate::state::ComplianceConfig;

#[derive(Accounts)]
pub struct InitializeExtraAccountMetaList<'info> {
    #[account(
        mut,
        constraint = admin.key() == config.admin @ RwaGuardError::UnauthorizedAdmin
    )]
    pub admin: Signer<'info>,

    pub mint: InterfaceAccount<'info, Mint>,

    #[account(
        seeds = [CONFIG_SEED, mint.key().as_ref()],
        bump = config.config_bump,
        has_one = mint,
    )]
    pub config: Account<'info, ComplianceConfig>,

    /// CHECK: ExtraAccountMetaList PDA initialized via spl-tlv-account-resolution.
    #[account(
        init,
        payer = admin,
        space = ExtraAccountMetaList::size_of(3).unwrap(),
        seeds = [EXTRA_ACCOUNT_METAS_SEED, mint.key().as_ref()],
        bump,
    )]
    pub extra_account_meta_list: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

pub fn extra_account_metas() -> Result<Vec<ExtraAccountMeta>> {
    Ok(vec![
        // Index 5: ComplianceConfig PDA -> [b"config", mint]
        ExtraAccountMeta::new_with_seeds(
            &[
                Seed::Literal {
                    bytes: CONFIG_SEED.to_vec(),
                },
                Seed::AccountKey { index: 1 },
            ],
            false,
            false,
        )
        .map_err(|_| ProgramError::InvalidAccountData)?,
        // Index 6: Sender KycRecord PDA -> [b"kyc", mint, source_token.owner]
        ExtraAccountMeta::new_with_seeds(
            &[
                Seed::Literal {
                    bytes: KYC_SEED.to_vec(),
                },
                Seed::AccountKey { index: 1 },
                Seed::AccountData {
                    account_index: 0,
                    data_index: TOKEN_ACCOUNT_OWNER_OFFSET,
                    length: PUBKEY_LEN,
                },
            ],
            false,
            false,
        )
        .map_err(|_| ProgramError::InvalidAccountData)?,
        // Index 7: Recipient KycRecord PDA -> [b"kyc", mint, destination_token.owner]
        ExtraAccountMeta::new_with_seeds(
            &[
                Seed::Literal {
                    bytes: KYC_SEED.to_vec(),
                },
                Seed::AccountKey { index: 1 },
                Seed::AccountData {
                    account_index: 2,
                    data_index: TOKEN_ACCOUNT_OWNER_OFFSET,
                    length: PUBKEY_LEN,
                },
            ],
            false,
            false,
        )
        .map_err(|_| ProgramError::InvalidAccountData)?,
    ])
}

pub fn handler(ctx: Context<InitializeExtraAccountMetaList>) -> Result<()> {
    let metas = extra_account_metas()?;
    let mut data = ctx.accounts.extra_account_meta_list.try_borrow_mut_data()?;
    ExtraAccountMetaList::init::<spl_transfer_hook_interface::instruction::ExecuteInstruction>(
        &mut data,
        &metas,
    )
    .map_err(|_| ProgramError::InvalidAccountData)?;

    Ok(())
}
