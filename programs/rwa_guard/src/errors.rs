use anchor_lang::prelude::*;

#[error_code]
pub enum RwaGuardError {
    #[msg("Caller is not the configured governance admin")]
    UnauthorizedAdmin,
    #[msg("Caller is not the configured KYC registrar")]
    UnauthorizedKycRegistrar,
    #[msg("Caller is not the configured token issuer")]
    UnauthorizedIssuer,
    #[msg("Caller is not the configured burn authority")]
    UnauthorizedBurner,
    #[msg("Caller is not the configured compliance officer")]
    UnauthorizedComplianceOfficer,
    #[msg("Token transfers are globally paused")]
    TransfersPaused,
    #[msg("Sender KYC record is inactive or frozen")]
    SenderKycInvalid,
    #[msg("Recipient KYC record is inactive or frozen")]
    RecipientKycInvalid,
    #[msg("KYC record has expired")]
    KycExpired,
    #[msg("Transfer hook called outside an active Token-2022 transfer CPI")]
    NotTransferring,
    #[msg("Provided KYC PDA does not match expected seeds or mint")]
    InvalidKycPda,
    #[msg("Token account does not belong to the expected Token-2022 mint")]
    InvalidTokenAccount,
    #[msg("Transfer amount must be greater than zero")]
    ZeroAmount,
    #[msg("Recovery destination vault must have an active, non-frozen KYC record")]
    RecoveryVaultKycInvalid,
}
