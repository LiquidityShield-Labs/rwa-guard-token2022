pub const CONFIG_SEED: &[u8] = b"config";
pub const KYC_SEED: &[u8] = b"kyc";
pub const MINT_AUTHORITY_SEED: &[u8] = b"mint-authority";
pub const PERMANENT_DELEGATE_SEED: &[u8] = b"permanent-delegate";
pub const EXTRA_ACCOUNT_METAS_SEED: &[u8] = b"extra-account-metas";

/// Byte offset of the `owner` pubkey inside an SPL Token / Token-2022 Account:
/// mint (32 bytes) -> owner (32 bytes).
pub const TOKEN_ACCOUNT_OWNER_OFFSET: u8 = 32;
pub const PUBKEY_LEN: u8 = 32;
