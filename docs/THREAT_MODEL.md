# Threat Model & Security Invariants

## 1. Security Invariants

1. **Zero Raw EOA Token Authorities:** Neither the Token-2022 Mint Authority nor the Permanent Delegate is an EOA. Both are zero-data PDAs (`mint_authority`, `permanent_delegate`) controlled exclusively by `rwa_guard`.
2. **Strict Role Separation:** Each operational flow requires a distinct role key stored in `ComplianceConfig`:
   - `admin` → pause/unpause & role rotation only.
   - `kyc_registrar` → `KycRecord` lifecycle only.
   - `issuer` → `mint_to_verified` only.
   - `burn_authority` → `permissioned_burn` only.
   - `compliance_officer` → `regulatory_seize` only.
3. **Transfer Hook CPI Integrity:** `transfer_hook_execute` verifies `TransferHookAccount.transferring == true` on both `source_token` and `destination_token`, preventing direct non-CPI spoofing calls.
4. **Recovery Vault KYC Enforcement:** `regulatory_seize` explicitly validates that the destination recovery vault has an active, non-frozen, unexpired `KycRecord` before invoking Token-2022 `transfer_checked`, ensuring the Transfer Hook CPI succeeds cleanly and seized funds cannot land in an unverified address.

## 2. Threat Matrix

| Threat / Attack Vector | Mitigation in `rwa_guard` | Test Coverage |
| :--- | :--- | :--- |
| Transfer to unverified wallet | `destination_kyc` PDA must exist and be active | `NEG-01` |
| Transfer to/from frozen or revoked wallet | `validate_active` checks `is_active && !is_frozen` | `NEG-02`, `NEG-08` |
| Transfer with expired KYC | `validate_active` checks `Clock::unix_timestamp <= expires_at` | `NEG-03` |
| Transfer during emergency pause | `config.paused == false` enforced for user transfers | `NEG-04` |
| Direct non-CPI call to Transfer Hook | `PodStateWithExtensions` checks `TransferHookAccount.transferring == true` | `NEG-05` |
| Spoofed `KycRecord` PDA | Anchor `seeds = [b"kyc", mint, token_account.owner]` + `has_one` checks | `NEG-06` |
| Missing `ExtraAccountMetaList` / hook accounts | Token-2022 rejects transfer when required hook accounts are omitted | `NEG-07` |
| Self-transfer bypass by frozen user | `source_kyc` and `destination_kyc` both validated on self-transfers | `NEG-08` |
| Privilege escalation across roles | Dedicated `constraint` checks per instruction (`Unauthorized*` errors) | `NEG-09`, `NEG-10`, `NEG-11` |
| Minting to unverified/frozen wallet | `mint_to_verified` validates `recipient_kyc` before CPI | `NEG-12` |
| Seizing into unverified/frozen recovery vault | `regulatory_seize` validates `recovery_kyc` before CPI | `NEG-13` |

## 3. Token-2022 Protocol Nuance: Permissioned Burn vs. Holder Self-Burn

In SPL Token-2022, the `TransferHook` extension is invoked on `transfer_checked`, **not** on `burn`.
- `rwa_guard::permissioned_burn` restricts **issuer/compliance-initiated burns** (burning from any holder's account via the `permanent_delegate` PDA) exclusively to `burn_authority`.
- If a regulated deployment must also prevent token holders from burning their own balances directly via `spl_token_2022::instruction::burn`, combine this architecture with the `DefaultAccountState::Frozen` extension and program-mediated thaw/transfer/freeze flows.

## 4. Solana Runtime Nuances Verified on Localnet

1. **CPI Reentrancy in `regulatory_seize`:** Because `rwa_guard` acts as both the Compliance Controller and the Transfer Hook program, calling `Token-2022::transfer_checked` from inside `rwa_guard` triggers `rwa_guard → Token-2022 → rwa_guard` reentrancy, which the Solana runtime forbids (`Cross-program invocation reentrancy not allowed for this instruction`). `regulatory_seize` solves this cleanly within a single program by validating `recovery_kyc` first and then atomically executing `burn` (via `permanent_delegate` PDA) + `mint_to` (via `mint_authority` PDA) inside the same transaction (net supply delta = 0). Production deployments requiring native `TransferChecked` logs during seize can split the hook into a separate read-only program.
2. **Self-Transfer Short-Circuit in Token-2022:** In SPL Token-2022, transferring from an ATA to the exact same ATA (`source == destination`) skips the Transfer Hook CPI. Non-self transfers (even between two wallets or accounts) always execute the hook and enforce `SenderKycInvalid` / `RecipientKycInvalid`.
