# rwa-guard-token2022

Production-grade Solana **Token-2022** + **Anchor** proof-of-concept for licensed Real-World Asset (RWA) compliance, combining:

- **Transfer Hook (`spl-transfer-hook-interface`)** — on-chain KYC/Whitelist, freeze, expiry, and global pause enforcement on every `transfer_checked`.
- **Permanent Delegate** — PDA-controlled regulatory recovery (`regulatory_seize`) and issuer redemption (`permissioned_burn`) with strict role separation.
- **Permissioned Burn** — restricted exclusively to the configured `burn_authority` signer via the `permanent_delegate` PDA.

## Architecture

```text
                        ┌─────────────────────────────────────────┐
                        │           ComplianceConfig PDA          │
                        │  admin | kyc_registrar | issuer |       │
                        │  burn_authority | compliance_officer    │
                        └────────────────────┬────────────────────┘
                                             │
        ┌────────────────────────────────────┼────────────────────────────────────┐
        ▼                                    ▼                                    ▼
┌───────────────────┐            ┌───────────────────────┐            ┌───────────────────────┐
│  mint_authority   │            │   permanent_delegate  │            │  TransferHook (CPI)   │
│       PDA         │            │          PDA          │            │  rwa_guard::execute   │
├───────────────────┤            ├───────────────────────┤            ├───────────────────────┤
│ mint_to_verified  │            │ permissioned_burn     │            │ 1. transferring==true │
│ (issuer only)     │            │ (burn_authority only) │            │ 2. paused == false    │
│ + KYC check       │            │                       │            │ 3. source_kyc active  │
│                   │            │ regulatory_seize      │            │ 4. dest_kyc active    │
│                   │            │ (compliance_officer)  │            │ 5. expiry & PDA check │
│                   │            │ + recovery KYC check  │            └───────────────────────┘
└───────────────────┘            └───────────────────────┘
```

## Threat Model Summary

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for full invariants and Token-2022 protocol notes.

| Attack Vector | Defense | Test |
| :--- | :--- | :--- |
| Unverified / frozen / expired recipient or sender | On-chain `KycRecord` PDA validation in Transfer Hook | `NEG-01..03`, `NEG-08` |
| Direct non-CPI hook spoofing | `TransferHookAccount.transferring == true` check | `NEG-05` |
| Spoofed `KycRecord` PDA | Canonical seed `[b"kyc", mint, token.owner]` verification | `NEG-06` |
| Omitting `ExtraAccountMetaList` | Token-2022 enforces hook account resolution | `NEG-07` |
| Role privilege escalation | Separate role keys in `ComplianceConfig` | `NEG-09..11` |
| Seize into unverified/frozen recovery vault | Explicit `recovery_kyc` validation in `regulatory_seize` | `NEG-13` |

## One-Command Local Verification

Requires Rust, Solana CLI (`2.1.21`), Anchor CLI (`0.31.1`), and Node.js (`22+`).

```bash
chmod +x scripts/verify-local.sh
./scripts/verify-local.sh
```
