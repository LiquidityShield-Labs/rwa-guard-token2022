#!/usr/bin/env bash
set -euo pipefail

echo "========================================"
echo " rwa-guard-token2022 Local Verification "
echo "========================================"
echo "rustc  : $(rustc --version)"
echo "solana : $(solana --version)"
echo "anchor : $(anchor --version)"
echo "node   : $(node --version)"
echo "----------------------------------------"

echo "[1/6] Installing Node dependencies..."
npm install

echo "[2/6] Running TypeScript typecheck..."
npm run typecheck

echo "[3/6] Checking Rust formatting (cargo fmt --check)..."
cargo fmt --all -- --check

echo "[4/6] Running cargo clippy (-D warnings)..."
cargo clippy --all-targets -- -D warnings

echo "[5/6] Building Anchor program..."
anchor build

echo "[6/6] Running full Anchor test suite..."
anchor test --skip-build

echo "All checks passed."
