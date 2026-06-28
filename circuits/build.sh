#!/usr/bin/env bash
# Build script for the sealed_sender circuit.
#
# Prerequisites:
#   - Node.js >= 18
#   - circom >= 2.1.6  (https://docs.circom.io/getting-started/installation/)
#   - snarkjs >= 0.7   (npm install -g snarkjs)
#   - Hermez powers-of-tau (downloaded by this script)
#
# Usage:
#   cd circuits
#   npm install          # install circomlib
#   ./build.sh
#
# Outputs (in circuits/build/):
#   sealed_sender_js/sealed_sender.wasm   - witness calculator (for client proving)
#   sealed_sender_final.zkey              - proving key (serve as static asset)
#   verification_key.json                 - verification key (check into repo)
#
# The verification key is the only artifact that needs to be in version control.
# The proving key and WASM are served to web clients as static assets.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
PTAU_DIR="$SCRIPT_DIR/ptau"
CIRCUIT="$SCRIPT_DIR/sealed_sender.circom"

mkdir -p "$BUILD_DIR" "$PTAU_DIR"

echo "=== Step 1: Compile circuit ==="
circom "$CIRCUIT" \
  --r1cs \
  --wasm \
  --sym \
  -o "$BUILD_DIR"

echo ""
echo "=== Step 2: Download powers-of-tau (Hermez ceremony, 2^16 constraints) ==="
PTAU_FILE="$PTAU_DIR/powersOfTau28_hez_final_16.ptau"
if [ ! -f "$PTAU_FILE" ]; then
  echo "Downloading pot16 from Hermez..."
  curl -L -o "$PTAU_FILE" \
    "https://hermez.s3-eu-west-1.amazonaws.com/powersOfTau28_hez_final_16.ptau"
else
  echo "Already have $PTAU_FILE"
fi

echo ""
echo "=== Step 3: Circuit-specific phase 2 trusted setup ==="
snarkjs groth16 setup \
  "$BUILD_DIR/sealed_sender.r1cs" \
  "$PTAU_FILE" \
  "$BUILD_DIR/sealed_sender_0000.zkey"

echo ""
echo "=== Step 4: Contribute randomness to phase 2 ==="
# In production, run a multi-party ceremony. For development, use a single
# random contribution. The --entropy flag reads from /dev/urandom.
snarkjs zkey contribute \
  "$BUILD_DIR/sealed_sender_0000.zkey" \
  "$BUILD_DIR/sealed_sender_final.zkey" \
  --name="hespercord-dev-1" \
  -v \
  --entropy "$(head -c 32 /dev/urandom | base64)"

echo ""
echo "=== Step 5: Export verification key ==="
snarkjs zkey export verificationkey \
  "$BUILD_DIR/sealed_sender_final.zkey" \
  "$BUILD_DIR/verification_key.json"

echo ""
echo "=== Done ==="
echo ""
echo "Artifacts:"
echo "  WASM (for clients):   $BUILD_DIR/sealed_sender_js/sealed_sender.wasm"
echo "  Proving key:          $BUILD_DIR/sealed_sender_final.zkey"
echo "  Verification key:     $BUILD_DIR/verification_key.json"
echo ""
echo "Next steps:"
echo "  1. Copy verification_key.json to internal/zkverify/vk.json"
echo "  2. Serve sealed_sender.wasm and sealed_sender_final.zkey as static assets"
echo "     (configure cmd/server/main.go to serve circuits/build/ at /zk/)"
echo "  3. For production, run a proper multi-party ceremony instead of step 4."
