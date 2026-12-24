# Architecture Deep-Dive — `rwa-guard-token2022`

This document details the on-chain account layouts, SPL Token-2022 extension mechanics, byte-level TLV validation, and protocol design trade-offs of `rwa_guard`.

---

## 1. Program Design: Unified Controller + Transfer Hook

`rwa_guard` is a single Anchor program (`programs/rwa_guard`) serving two strictly separated roles:
1. **Compliance & Issuance Controller:** Owns `ComplianceConfig` and `KycRecord` state accounts, and controls two zero-data signer PDAs (`mint_authority` and `permanent_delegate`).
2. **SPL Token-2022 Transfer Hook:** Implements the `spl-transfer-hook-interface:execute` discriminator via Anchor's `#[instruction(discriminator = ExecuteInstruction::SPL_DISCRIMINATOR_SLICE)]` attribute.

### Single-Program vs. Two-Program Trade-Off

| Dimension | Unified Single Program (`rwa_guard`) | Split Two-Program Architecture |
| :--- | :--- | :--- |
| **Deployment & Audit Surface** | Single program ID, single IDL, zero cross-program CPI drift | Two program IDs, two IDLs, cross-program account ownership checks |
| **Transfer Hook Enforcement** | Identical Token-2022 CPI validation on every `transfer_checked` | Identical |
| **Regulatory Seize Mechanism** | Atomic `burn` (`permanent_delegate`) + `mint_to` (`mint_authority`) with **net-zero supply delta** (avoids Solana's forbidden `A -> B -> A` CPI reentrancy) | Can invoke `Token-2022::transfer_checked` directly from Controller -> Token-2022 -> Hook (no reentrancy) |
| **Best Fit** | Self-contained institutional PoCs, reference implementations, and issuers preferring minimal deployment surface | Production issuers requiring native `TransferChecked` explorer logs during regulatory seize |

---

## 2. PDA & Account Layout Reference

### 2.1 `ComplianceConfig` PDA
- **Seeds:** `[b"config", mint.key().as_ref()]`
- **Discriminator:** 8 bytes
- **Fields (`InitSpace`):**
  - `mint: Pubkey` (32) — Bound Token-2022 mint
  - `admin: Pubkey` (32) — Governance authority (pause, operational role rotation, `propose_admin`)
  - `pending_admin: Option<Pubkey>` (33) — Two-step ownership transfer nominee
  - `kyc_registrar: Pubkey` (32) — Exclusively manages `KycRecord` PDAs
  - `issuer: Pubkey` (32) — Exclusively invokes `mint_to_verified`
  - `burn_authority: Pubkey` (32) — Exclusively invokes `permissioned_burn`
  - `compliance_officer: Pubkey` (32) — Exclusively invokes `regulatory_seize`
  - `paused: bool` (1) — Emergency circuit breaker for user transfers and minting
  - `config_bump: u8` (1), `mint_auth_bump: u8` (1), `delegate_bump: u8` (1)

### 2.2 `KycRecord` PDA
- **Seeds:** `[b"kyc", mint.key().as_ref(), wallet.key().as_ref()]`
- **Discriminator:** 8 bytes
- **Fields (`InitSpace`):**
  - `mint: Pubkey` (32)
  - `wallet: Pubkey` (32)
  - `is_active: bool` (1)
  - `is_frozen: bool` (1)
  - `tier: u8` (1) — Application-defined investor / jurisdiction tier
  - `expires_at: i64` (8) — Unix timestamp in seconds (`0` = no expiry; must be `>= 0`)
  - `bump: u8` (1)
- **Expiry Boundary:** Valid iff `expires_at == 0 || Clock::unix_timestamp <= expires_at`. Strictly expired when `now > expires_at`.

### 2.3 Zero-Data Authority PDAs
- **`mint_authority`:** `[b"mint-authority", mint.key().as_ref()]` — Set as the Token-2022 Mint Authority during `initialize_mint`.
- **`permanent_delegate`:** `[b"permanent-delegate", mint.key().as_ref()]` — Set as the Token-2022 Permanent Delegate extension during `initialize_mint`.
- **No Raw EOA Authority:** Neither Mint Authority, Permanent Delegate, nor Transfer Hook authority (`None`, immutable) is held by an EOA.

---

## 3. Token-2022 Mint Extension Initialization Order

SPL Token-2022 requires all Mint extensions to be initialized **before** `initialize_mint2`. `initialize_mint` enforces this exact sequence:

1. Calculate TLV account size with `ExtensionType::try_calculate_account_len::<SplMint>(&[ExtensionType::TransferHook, ExtensionType::PermanentDelegate])`.
2. Allocate rent-exempt account owned by `TOKEN_2022_PROGRAM_ID`.
3. `transfer_hook::instruction::initialize(mint, authority = None, program_id = Some(rwa_guard::ID))` — locks the Transfer Hook immutably to `rwa_guard`.
4. `spl_token_2022::instruction::initialize_permanent_delegate(mint, permanent_delegate_pda)`.
5. `spl_token_2022::instruction::initialize_mint2(mint, mint_authority_pda, freeze_authority = None, decimals)`.

---

## 4. `ExtraAccountMetaList` Dynamic Offset Resolution

The `ExtraAccountMetaList` PDA (`[b"extra-account-metas", mint]`) encodes 3 dynamic account resolutions using `spl-tlv-account-resolution`:

| Extra Index | Account | Resolution Rule |
| :---: | :--- | :--- |
| **5** | `ComplianceConfig` | `[Literal(b"config"), AccountKey(index=1 /* mint */)]` |
| **6** | `source_kyc` | `[Literal(b"kyc"), AccountKey(index=1), AccountData(account=0, offset=32, len=32)]` |
| **7** | `destination_kyc` | `[Literal(b"kyc"), AccountKey(index=1), AccountData(account=2, offset=32, len=32)]` |

Because an SPL Token / Token-2022 Account stores `mint` at bytes `0..32` and `owner` at bytes `32..64`, `AccountData { offset: 32, len: 32 }` lets any compliant wallet or SDK (`createTransferCheckedWithTransferHookInstruction`) derive both sender and recipient `KycRecord` PDAs directly from the on-chain token accounts without custom off-chain indexing.

---

## 5. Byte-Level `TransferHookAccount` TLV Verification

Anchor's `InterfaceAccount<'info, TokenAccount>` deserializes only the base 165-byte SPL Token Account fields and does not expose Token-2022 TLV extensions. Inside `transfer_hook_execute`, `assert_is_transferring` performs raw zero-copy TLV unpacking:

```rust
let data = token_account_info.try_borrow_data()?;
let state = PodStateWithExtensions::<PodAccount>::unpack(&data)?;
let hook_ext = state.get_extension::<TransferHookAccount>()?;
require!(bool::from(hook_ext.transferring), RwaGuardError::NotTransferring);
```

Because **only** the SPL Token-2022 program can mutate `TransferHookAccount.transferring` to `true` immediately before invoking the Transfer Hook CPI (and resets it to `false` immediately after), this check cryptographically prevents direct non-CPI spoofing calls to `transfer_hook_execute` (`NEG-05`).
