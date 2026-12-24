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

echo "[1/5] Installing Node dependencies..."
npm install

echo "[2/5] Running TypeScript typecheck..."
npm run typecheck

echo "[3/5] Running cargo clippy (-D warnings)..."
cargo clippy --all-targets -- -D warnings

echo "[4/5] Building Anchor program..."
anchor build

echo "[5/5] Running full Anchor test suite..."
anchor test

echo "All checks passed."
