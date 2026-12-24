# Threat Model & Security Audit Reference

This document provides an audit-oriented threat model for `rwa-guard-token2022`, organized into:
1. **On-Chain Mitigated Threats** (mapped to exact instructions, error codes, and tests)
2. **SPL Token-2022 & Solana Runtime Nuances**
3. **Operational & Governance Assumptions for Production**

---

## 1. On-Chain Mitigated Threats

| Threat / Attack Vector | Affected Flow(s) | On-Chain Mitigation | Error Code | Verification Test |
| :--- | :--- | :--- | :--- | :---: |
| **Transfer to unverified wallet** | `transfer_checked` | `destination_kyc` PDA must be initialized and active | `AccountNotInitialized` (`3012`) | `NEG-01` |
| **Transfer to frozen/revoked recipient** | `transfer_checked` | `KycRecord::validate_active` checks `is_active && !is_frozen` | `RecipientKycInvalid` | `NEG-02` |
| **Transfer from frozen/revoked sender** | `transfer_checked` | `KycRecord::validate_active` checks `is_active && !is_frozen` | `SenderKycInvalid` | `NEG-08` |
| **Transfer with expired KYC** | `transfer_checked` | `expires_at > 0 && Clock::unix_timestamp <= expires_at` | `KycExpired` | `NEG-03` |
| **Transfer or mint during emergency pause** | `transfer_checked`, `mint_to_verified` | `require!(!config.paused)` circuit breaker | `TransfersPaused` | `NEG-04` |
| **Direct non-CPI Transfer Hook spoofing** | `transfer_hook_execute` | Zero-copy TLV unpack verifies `TransferHookAccount.transferring == true` on both token accounts | `NotTransferring` | `NEG-05` |
| **Spoofed `KycRecord` PDA substitution** | `mint_to_verified`, `regulatory_seize`, `transfer_hook_execute` | Canonical PDA seed `[b"kyc", mint, token.owner]` + `mint` & `wallet` equality constraints | `ConstraintSeeds` / `InvalidKycPda` | `NEG-06` |
| **Hook bypass by omitting `ExtraAccountMetaList`** | `transfer_checked` | Token-2022 runtime enforces hook invocation and required extra accounts | `NotEnoughAccountKeys` | `NEG-07` |
| **Role privilege escalation (`admin` -> mint)** | `mint_to_verified` | Strict `issuer.key() == config.issuer` constraint | `UnauthorizedIssuer` | `NEG-09` |
| **Role privilege escalation (`issuer` -> burn)** | `permissioned_burn` | Strict `burn_authority.key() == config.burn_authority` constraint | `UnauthorizedBurner` | `NEG-10` |
| **Role privilege escalation (`burn_authority` -> seize)** | `regulatory_seize` | Strict `compliance_officer.key() == config.compliance_officer` constraint | `UnauthorizedComplianceOfficer` | `NEG-11` |
| **Role privilege escalation (`admin` -> KYC)** | `upsert_kyc` | Strict `kyc_registrar.key() == config.kyc_registrar` constraint | `UnauthorizedKycRegistrar` | `NEG-19` |
| **Minting to frozen/unverified recipient** | `mint_to_verified` | `recipient_kyc.validate_active` enforced before `mint_to` CPI | `RecipientKycInvalid` | `NEG-12` |
| **Seizing into frozen/unverified recovery vault** | `regulatory_seize` | `recovery_kyc.validate_active` enforced before atomic `burn + mint_to` | `RecoveryVaultKycInvalid` | `NEG-13` |
| **Zero-amount dust / log-spam operations** | `mint_to_verified`, `permissioned_burn`, `regulatory_seize` | `require!(amount > 0)` | `ZeroAmount` | `NEG-14` |
| **Bricking roles via zero/default pubkey** | `initialize_mint`, `rotate_roles`, `propose_admin`, `upsert_kyc` | `require!(pubkey != Pubkey::default())` | `ZeroPubkey` | `NEG-15` |
| **Invalid negative KYC expiry timestamp** | `upsert_kyc` | `require!(expires_at >= 0)` | `InvalidExpiry` | `NEG-16` |
| **Admin ownership hijack / premature accept** | `propose_admin`, `accept_admin` | Two-step handshake (`pending_admin` must exist and sign `accept_admin`) | `NoPendingAdmin` / `PendingAdminMismatch` | `NEG-17` |
| **Re-initializing `ExtraAccountMetaList`** | `initialize_extra_account_meta_list` | Anchor `init` constraint prevents re-initialization | `already in use` (`0x0`) | `NEG-18` |
| **No-op self-seize event spoofing** | `regulatory_seize` | `recovery_token_account.key() != from_token_account.key()` | `SameAccountSeize` | `NEG-20` |

---

## 2. SPL Token-2022 & Solana Runtime Nuances

Auditors and integrators must account for three protocol-level behaviors of SPL Token-2022 and the Solana runtime:

1. **Permissioned Burn vs. Holder Self-Burn:**
   - In SPL Token-2022, `TransferHook` is invoked on `transfer_checked`, **not** on `burn`.
   - `rwa_guard::permissioned_burn` restricts **delegate-initiated burns** (burning from any holder's account via the `permanent_delegate` PDA) exclusively to `burn_authority`.
   - A token holder with an unfrozen Token-2022 ATA can still invoke `spl_token_2022::instruction::burn` on their own balance. If regulatory rules prohibit holder-initiated self-burn, enable the **`DefaultAccountState::Frozen`** extension in production and mediate all transfers/burns through program-controlled thaw -> execute -> freeze instructions.

2. **CPI Reentrancy Constraint in `regulatory_seize`:**
   - Because `rwa_guard` is also the mint's Transfer Hook program, calling `Token-2022::transfer_checked` from inside `rwa_guard` triggers `rwa_guard -> Token-2022 -> rwa_guard` reentrancy, which the Solana runtime forbids (`Cross-program invocation reentrancy not allowed for this instruction`).
   - `regulatory_seize` solves this cleanly within a single program by validating `recovery_kyc` first and atomically executing `burn` (`permanent_delegate` PDA) + `mint_to` (`mint_authority` PDA) in the same instruction (**net supply delta = 0**).

3. **Identical Self-Transfer Short-Circuit (`source == destination`):**
   - SPL Token-2022 short-circuits and skips the Transfer Hook CPI when `source_token == destination_token`. Because balances cannot leave the account, this does not allow a frozen wallet to exfiltrate tokens; any transfer to a distinct token account (even another ATA owned by the same wallet) triggers the Transfer Hook and enforces `SenderKycInvalid` / `RecipientKycInvalid`.

---

## 3. Operational & Governance Assumptions (Production Guidance)

- **Multisig Custody (Squads v4):** In production, `admin`, `issuer`, `burn_authority`, and `compliance_officer` must be hardware-backed multisigs (e.g., Squads v4) rather than single EOAs, with separate signers across operational and governance roles.
- **Immutable Transfer Hook Authority:** `initialize_mint` sets the Token-2022 Transfer Hook authority to `None`, preventing any key from detaching or swapping the compliance hook after issuance. Program upgrades should be governed by a timelocked multisig on the BPF Loader Upgradeable authority (or set immutable once audited).
- **Off-Chain KYC Attestation Pipeline:** `kyc_registrar` should be backed by a deterministic, audited compliance service that syncs verified KYC/AML provider decisions (including `tier` and `expires_at`) on-chain and monitors `KycUpdated`, `TokensMinted`, `TokensBurned`, and `RegulatorySeize` events.
