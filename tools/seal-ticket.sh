#!/usr/bin/env bash
# Seals a ticket with the engine's public key, so only the engine can open it.
# Usage:  printf '%s' '{"repo":"owner/name","episode":"ID","machines":12}' | bash tools/seal-ticket.sh
# Optional keys: "ref" (default main), "scale" (e.g. "0.5"), "session_url" (YouTube upload link).
set -euo pipefail
DIR=$(cd "$(dirname "$0")/.." && pwd)
OAEP=(-pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256)
k=$(openssl rand -hex 32); iv=$(openssl rand -hex 16)
w=$(printf '%s %s' "$k" "$iv" | openssl pkeyutl -encrypt -pubin -inkey "$DIR/engine-public.pem" "${OAEP[@]}" | base64 -w0)
c=$(openssl enc -aes-256-ctr -K "$k" -iv "$iv" | base64 -w0)
printf '%s.%s\n' "$w" "$c"
