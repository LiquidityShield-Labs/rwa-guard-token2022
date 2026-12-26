# rwa-guard-token2022

**Institutional-grade Solana SPL Token-2022 + Anchor reference implementation for licensed Real-World Asset (RWA) compliance.**

[![CI](https://github.com/LiquidityShield-Labs/rwa-guard-token2022/actions/workflows/ci.yml/badge.svg)](https://github.com/LiquidityShield-Labs/rwa-guard-token2022/actions/workflows/ci.yml)
[![Anchor](https://img.shields.io/badge/Anchor-0.31.1-blue.svg)](https://www.anchor-lang.com/)
[![Solana CLI](https://img.shields.io/badge/Solana%20CLI-2.1.21-9945FF.svg)](https://solana.com/)
[![Token-2022](https://img.shields.io/badge/SPL-Token--2022-14F195.svg)](https://spl.solana.com/token-2022)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Overview

`rwa-guard-token2022` demonstrates a defense-in-depth RWA token architecture on Solana using **SPL Token-2022 Extensions** and **strict PDA-based authority separation**:

- **On-Chain Transfer Hook (`spl-transfer-hook-interface`):** Enforces KYC/whitelist status, freeze overrides, Unix timestamp expiration, and a global emergency pause on every `transfer_checked`, with zero-copy `TransferHookAccount.transferring` TLV verification to defeat direct non-CPI spoofing.
- **Permanent Delegate with Strict RBAC:** Separates `admin`, `kyc_registrar`, `issuer`, `burn_authority`, and `compliance_officer` into five distinct role keys in `ComplianceConfig`. Zero EOAs hold raw Token-2022 Mint Authority or Permanent Delegate privileges.
- **Atomic Regulatory Recovery (`regulatory_seize`):** Recovers tokens from any account (including frozen/sanctioned wallets) into a strictly KYC-verified recovery vault via atomic `burn + mint_to` (**net-zero supply delta**), cleanly eliminating Solana's forbidden `A -> B -> A` CPI reentrancy.
- **Two-Step Admin Governance:** Protects mint ownership with `propose_admin -> accept_admin` and strict `Pubkey::default()` guards across all role assignments.

---

## Architecture & Authority Separation

```mermaid
flowchart TB
    subgraph Roles["5-Role RBAC (ComplianceConfig PDA)"]
        A[admin<br/>Pause / Rotate / Propose Admin]
        K[kyc_registrar<br/>Upsert / Freeze / Revoke KYC]
        I[issuer<br/>Mint to Verified]
        B[burn_authority<br/>Permissioned Burn]
        C[compliance_officer<br/>Regulatory Seize]
    end

    subgraph Program["rwa_guard Anchor Program"]
        CFG["ComplianceConfig PDA<br/>[b'config', mint]"]
        KYC["KycRecord PDAs<br/>[b'kyc', mint, wallet]"]
        META["ExtraAccountMetaList PDA<br/>[b'extra-account-metas', mint]"]
        MA["mint_authority PDA<br/>[b'mint-authority', mint]"]
        PD["permanent_delegate PDA<br/>[b'permanent-delegate', mint]"]
        HOOK["transfer_hook_execute<br/>(SPL ExecuteInstruction)"]
    end

    subgraph T22["SPL Token-2022 Mint"]
        MINT["RWA Mint<br/>TransferHook (immutable)<br/>PermanentDelegate"]
    end

    A --> CFG
    K --> KYC
    I --> MA --> MINT
    B --> PD --> MINT
    C --> PD
    C --> MA
    MINT -- "transfer_checked CPI" --> HOOK
    META -. "Dynamic Offset Resolution" .-> HOOK
    CFG --> HOOK
    KYC --> HOOK
```

---

## CPI & Transfer Hook Execution Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Client as Wallet / SDK
    participant T22 as SPL Token-2022
    participant Hook as rwa_guard::transfer_hook_execute

    Client->>T22: transfer_checked (with resolved ExtraAccountMetas)
    T22->>T22: Validate balances, decimals, authority
    T22->>T22: Set TransferHookAccount.transferring = true
    T22->>Hook: CPI -> ExecuteInstruction (source, mint, dest, owner, metas, config, src_kyc, dst_kyc)
    Hook->>Hook: 1. Unpack TLV: assert transferring == true on source & dest
    Hook->>Hook: 2. Assert !config.paused (global circuit breaker)
    Hook->>Hook: 3. Verify source_kyc PDA active, !frozen, now <= expires_at
    Hook->>Hook: 4. Verify destination_kyc PDA active, !frozen, now <= expires_at
    Hook-->>T22: Ok(())
    T22->>T22: Reset transferring = false & commit balance update
    T22-->>Client: Confirmed
```

---

## Atomic Regulatory Seize Flow (Avoiding CPI Reentrancy)

Because `rwa_guard` is also the mint's Transfer Hook program, calling `Token-2022::transfer_checked` from inside `rwa_guard` triggers `rwa_guard -> Token-2022 -> rwa_guard` reentrancy, which the Solana runtime forbids. `regulatory_seize` solves this atomically inside one transaction:

```mermaid
flowchart LR
    CO[compliance_officer<br/>Signer] --> V1{Validate recovery_kyc<br/>active & !frozen & unexpired}
    V1 -- Pass --> BURN["CPI 1: token_2022::burn<br/>Signer: permanent_delegate PDA<br/>Target: from_token_account (-amount)"]
    BURN --> MINT["CPI 2: token_2022::mint_to<br/>Signer: mint_authority PDA<br/>Target: recovery_token_account (+amount)"]
    MINT --> EVT["Emit RegulatorySeize Event<br/>Net Supply Delta = 0"]
```

---

## Role-Based Access Control (RBAC) Matrix

| Role | Permitted Instructions | Explicitly Blocked From |
| :--- | :--- | :--- |
| **`admin`** | `set_paused`, `rotate_roles`, `propose_admin`, `initialize_extra_account_meta_list` | Minting, burning, seizing, modifying KYC |
| **`pending_admin`** | `accept_admin` (completes 2-step admin handover) | All other instructions until accepted |
| **`kyc_registrar`** | `upsert_kyc` (approve, update tier/expiry, freeze, revoke) | Minting, burning, seizing, pausing |
| **`issuer`** | `mint_to_verified` (requires active recipient KYC & unpaused mint) | Burning, seizing, modifying KYC, pausing |
| **`burn_authority`** | `permissioned_burn` (via `permanent_delegate` PDA) | Minting, seizing, modifying KYC, pausing |
| **`compliance_officer`** | `regulatory_seize` (atomic `burn + mint_to` into KYC-verified recovery vault) | Minting, burning, modifying KYC, pausing |

---

## PDA & Account Schema Reference

| Account / PDA | Canonical Seeds | Purpose & Key Invariants |
| :--- | :--- | :--- |
| **`ComplianceConfig`** | `[b"config", mint]` | Stores all 5 role keys, `pending_admin`, `paused`, and PDA bumps. Rejects `Pubkey::default()`. |
| **`KycRecord`** | `[b"kyc", mint, wallet]` | Stores `is_active`, `is_frozen`, `tier`, `expires_at` (`0` = perpetual, `>= 0`). |
| **`ExtraAccountMetaList`** | `[b"extra-account-metas", mint]` | Resolves `ComplianceConfig`, `source_kyc`, and `destination_kyc` dynamically from Token-2022 owner offset `32..64`. |
| **`mint_authority`** | `[b"mint-authority", mint]` | Zero-data PDA acting as Token-2022 Mint Authority. |
| **`permanent_delegate`** | `[b"permanent-delegate", mint]` | Zero-data PDA acting as Token-2022 Permanent Delegate. |

---

## Security Invariants & Verification Matrix (30 / 30 Passing)

| Category | Test IDs | Verified Invariants |
| :--- | :---: | :--- |
| **Setup & Lifecycle** | `HP-01` – `HP-03` | Token-2022 `TransferHook` + `PermanentDelegate` mint init, `ExtraAccountMetaList` canonical PDA, KYC upsert lifecycle |
| **Happy Paths** | `HP-04` – `HP-10` | Verified mint, compliant Transfer Hook transfer, self-transfer, `permissioned_burn`, atomic `regulatory_seize` (net-zero supply delta), pause/unpause, operational role rotation, 2-step `propose_admin -> accept_admin` |
| **KYC & Pause Enforcement** | `NEG-01` – `NEG-04`, `NEG-08`, `NEG-12`, `NEG-13` | Blocks unverified, frozen, expired, and globally paused transfers/mints; blocks `regulatory_seize` into frozen/unverified recovery vaults |
| **CPI & Account Spoofing** | `NEG-05` – `NEG-07`, `NEG-18` | Blocks direct non-CPI hook calls (`NotTransferring`), spoofed `KycRecord` PDAs, omitted `ExtraAccountMetaList`, and duplicate meta-list re-initialization |
| **RBAC & Input Guards** | `NEG-09` – `NEG-11`, `NEG-14` – `NEG-17`, `NEG-19`, `NEG-20` | Blocks cross-role privilege escalation, zero-amount operations, zero/default pubkeys, negative expiry timestamps, unauthorized `accept_admin`, and same-account seize |

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full audit-grade documentation.

---

## Quickstart & Local Verification

### Pinned Toolchain Versions
- **Rust:** `stable` (with `rustfmt` and `clippy`)
- **Solana CLI (Agave):** `2.1.21`
- **Anchor CLI:** `0.31.1`
- **Node.js:** `22.x`

### One-Command Verification
```bash
git clone https://github.com/LiquidityShield-Labs/rwa-guard-token2022.git
cd rwa-guard-token2022
chmod +x scripts/verify-local.sh
./scripts/verify-local.sh
```

`scripts/verify-local.sh` prints exact toolchain versions and runs:
1. `npm install && npm run typecheck`
2. `cargo fmt --check`
3. `cargo clippy --all-targets -- -D warnings`
4. `anchor build`
5. `anchor test --skip-build`

### Devnet Deployment Guide
```bash
solana config set --url devnet
solana airdrop 2
anchor keys sync
anchor build
anchor deploy --provider.cluster devnet
```

> **Reproducible SBF Build Note:** `Cargo.lock` is intentionally committed with Cargo `1.79.0`-compatible transitive pins (`blake3 1.5.5`, `zeroize 1.8.1`, `proc-macro-crate 3.2.0`, `indexmap 2.7.1`, `ahash 0.8.11`, `unicode-segmentation 1.12.0`) so Solana `2.1.21`'s SBF `platform-tools` compiles deterministically without `edition2024` conflicts.

---

## License

MIT — see [LICENSE](LICENSE).

---

## Roadmap / Next Milestones

The current repository (`30/30` passing tests, Transfer Hook spoofing protection, atomic `burn + mint_to` recovery, and formal threat model) serves as the completed open-source foundation. Planned public-goods next milestones:

- **Milestone 1 — Published `crates.io` Security SDK & CLI Verifier:** Package `rwa-guard-token2022` as a versioned `crates.io` Rust SDK with drop-in Transfer Hook spoofing guards and a standalone CLI verifier for auditing Token-2022 mint extensions and `ExtraAccountMetaList` layouts.
- **Milestone 2 — Expanded Fuzzing / Invariant Suite & Formal Transfer Hook Spoofing Guide:** Add a CI-integrated adversarial fuzzing and invariant test harness (covering CPI spoofing, partial burn+mint reverts, and delegate/freeze interactions) alongside a public Token-2022 RWA Security & Threat-Modeling Guide.
- **Milestone 3 — Upstream `solana-foundation/program-examples` Integration PR:** Contribute a production-grade, minimal RWA Transfer Hook security reference example and documentation PR to `solana-foundation/program-examples` (with Anchor and native Rust quickstarts).
