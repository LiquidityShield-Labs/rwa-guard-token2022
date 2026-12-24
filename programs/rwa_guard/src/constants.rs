//! Canonical PDA seed prefixes and SPL Token-2022 account layout constants.

/// Seed prefix for the global [`crate::state::ComplianceConfig`] PDA: `[b"config", mint]`.
pub const CONFIG_SEED: &[u8] = b"config";

/// Seed prefix for per-wallet [`crate::state::KycRecord`] PDAs: `[b"kyc", mint, wallet]`.
pub const KYC_SEED: &[u8] = b"kyc";

/// Seed prefix for the zero-data Token-2022 Mint Authority PDA: `[b"mint-authority", mint]`.
pub const MINT_AUTHORITY_SEED: &[u8] = b"mint-authority";

/// Seed prefix for the zero-data Token-2022 Permanent Delegate PDA: `[b"permanent-delegate", mint]`.
pub const PERMANENT_DELEGATE_SEED: &[u8] = b"permanent-delegate";

/// Canonical `spl-transfer-hook-interface` seed prefix: `[b"extra-account-metas", mint]`.
pub const EXTRA_ACCOUNT_METAS_SEED: &[u8] = b"extra-account-metas";

/// Byte offset of the `owner` pubkey inside an SPL Token / Token-2022 Account layout:
/// `mint` (bytes `0..32`) followed by `owner` (bytes `32..64`).
pub const TOKEN_ACCOUNT_OWNER_OFFSET: u8 = 32;

/// Byte length of a Solana `Pubkey`.
pub const PUBKEY_LEN: u8 = 32;
