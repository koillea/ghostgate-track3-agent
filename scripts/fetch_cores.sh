#!/usr/bin/env bash
# Stage clean RTL cores for the training arena into arena_designs/ (git-ignored, like Trust-Hub).
# These are real, open designs to practice on besides the tiny built-in practice cores:
#   - secworks AES-128/256 core (BSD-2-Clause) -> arena_designs/aes/  (top: aes)
#   - the CSAW 2026 FIR audio-filter baseline (your team's public repo) -> arena_designs/fir/
# Run from the repo root:  bash scripts/fetch_cores.sh
set -euo pipefail
root="$(pwd)/arena_designs"; tmp="$(mktemp -d)"
mkdir -p "$root/aes" "$root/fir"

git clone --depth 1 https://github.com/secworks/aes "$tmp/aes"
cp "$tmp"/aes/src/rtl/{aes,aes_core,aes_encipher_block,aes_decipher_block,aes_key_mem,aes_sbox,aes_inv_sbox}.v "$root/aes/"

git clone --depth 1 https://github.com/KennethLei1492/Final-CSAW-2026-Documentation "$tmp/csaw26"
cp "$tmp"/csaw26/challenge_3/experiments/phase05/05b-astra/rtl/baseline/fir_audio_top.v "$root/fir/"

rm -rf "$tmp"
echo "staged:"; echo "  arena_designs/aes/   (top: aes)"; echo "  arena_designs/fir/   (top: fir_audio_top)"
echo
echo "run the arena on them, e.g.:"
echo "  python -m agent.ghostgate arena --offline --minutes 60 \\"
echo "    --designs practice/track3 \"arena_designs/fir/fir_audio_top.v:fir_audio_top\" \\"
echo "    \"\$(ls arena_designs/aes/*.v | paste -sd, -):aes\""
