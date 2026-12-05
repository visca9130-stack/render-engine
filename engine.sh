#!/usr/bin/env bash
# Shared helpers for the engine workflows.
#
# Nothing a project is made of is ever readable here. The order ticket, every
# rendered piece and the upload link are sealed with the engine key pair:
#   - engine-public.pem (in this repo) can only LOCK things;
#   - the private half, which can UNLOCK them, exists only as the repository
#     secret ENGINE_PRIVATE_KEY, which GitHub never shows in logs.
# Each piece gets its own random AES-256 key; that key is locked with RSA-OAEP.

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PUBKEY="$ENGINE_DIR/engine-public.pem"
OAEP=(-pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256)

_fail() { echo "::error::$1"; exit 1; }

# Writes the private key to the runner's temp folder (the machine is wiped after the job).
_private_key() {
  local key="$RUNNER_TEMP/engine.key"
  if [ ! -s "$key" ]; then
    [ -n "${ENGINE_PRIVATE_KEY:-}" ] || _fail "ENGINE_PRIVATE_KEY secret is missing"
    ( umask 077; printf '%s\n' "$ENGINE_PRIVATE_KEY" > "$key" )
  fi
  echo "$key"
}

# open_ticket: unlocks $TICKET ("<locked key>.<locked json>"), hides every value from
# the logs, then exports T_REPO, T_REF, T_EPISODE, T_MACHINES, T_SCALE, T_SESSION_URL.
open_ticket() {
  [ -n "${TICKET:-}" ] || _fail "No ticket given"
  local key kv plain v
  key=$(_private_key)
  kv=$(printf '%s' "${TICKET%%.*}" | base64 -d | openssl pkeyutl -decrypt -inkey "$key" "${OAEP[@]}" 2>/dev/null) \
    || _fail "Ticket could not be opened (wrong key?)"
  plain=$(printf '%s' "${TICKET#*.}" | base64 -d | openssl enc -d -aes-256-ctr -K "${kv% *}" -iv "${kv#* }" 2>/dev/null) \
    || _fail "Ticket could not be opened"
  jq -e . >/dev/null 2>&1 <<<"$plain" || _fail "Ticket is not valid"

  v=$(jq -r '.repo // ""' <<<"$plain")
  [[ "$v" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || _fail "Ticket has no valid repo"
  echo "::add-mask::$v"; echo "::add-mask::${v#*/}"
  echo "T_REPO=$v" >> "$GITHUB_ENV"

  v=$(jq -r '.episode // ""' <<<"$plain")
  [[ "$v" =~ ^[A-Za-z0-9_-]+$ ]] || _fail "Ticket has no valid episode"
  echo "::add-mask::$v"
  echo "T_EPISODE=$v" >> "$GITHUB_ENV"

  v=$(jq -r '.session_url // ""' <<<"$plain")
  if [ -n "$v" ]; then
    echo "::add-mask::$v"
    [[ "$v" == https://www.googleapis.com/upload/youtube/v3/videos*upload_id=* ]] || _fail "Ticket upload link is not a YouTube upload link"
  fi
  echo "T_SESSION_URL=$v" >> "$GITHUB_ENV"

  v=$(jq -r '.ref // "main"' <<<"$plain")
  [[ "$v" =~ ^[A-Za-z0-9_./-]+$ ]] || _fail "Ticket has no valid ref"
  echo "T_REF=$v" >> "$GITHUB_ENV"

  v=$(jq -r '.machines // 12' <<<"$plain")
  if ! [[ "$v" =~ ^[0-9]+$ ]] || [ "$v" -lt 1 ] || [ "$v" -gt 20 ]; then v=12; fi
  echo "T_MACHINES=$v" >> "$GITHUB_ENV"

  v=$(jq -r '.scale // ""' <<<"$plain")
  [[ -z "$v" || "$v" =~ ^[0-9.]+$ ]] || _fail "Ticket has no valid scale"
  echo "T_SCALE=$v" >> "$GITHUB_ENV"
  echo "Ticket opened."
}

# fetch_project: shallow-clones the private project into ./work with the read-only
# deploy key CONTENT_SSH_KEY (it can read that one repo and nothing else).
fetch_project() {
  [ -n "${CONTENT_SSH_KEY:-}" ] || _fail "CONTENT_SSH_KEY secret is missing"
  local dir="$RUNNER_TEMP/ssh"
  mkdir -p "$dir"; chmod 700 "$dir"
  ( umask 077; printf '%s
' "$CONTENT_SSH_KEY" > "$dir/key" )
  # GitHub's published SSH host key, so the clone cannot be redirected elsewhere.
  echo "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" > "$dir/known_hosts"
  GIT_SSH_COMMAND="ssh -i $dir/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$dir/known_hosts -o StrictHostKeyChecking=yes"     git clone --quiet --depth 1 --branch "$T_REF" "git@github.com:${T_REPO}.git" work 2>/dev/null     || _fail "Could not fetch the project (check CONTENT_SSH_KEY and the deploy key)"
  git -C work remote remove origin
  rm -f "$dir/key"
  echo "Project fetched."
}

# seal <file> <name>: locks <file> into sealed/<name>.bin + sealed/<name>.key, deletes <file>.
seal() {
  local k iv sum
  mkdir -p "$GITHUB_WORKSPACE/sealed"
  k=$(openssl rand -hex 32); iv=$(openssl rand -hex 16)
  sum=$(sha256sum "$1" | cut -d' ' -f1)
  openssl enc -aes-256-ctr -K "$k" -iv "$iv" -in "$1" -out "$GITHUB_WORKSPACE/sealed/$2.bin"
  printf '%s %s %s' "$k" "$iv" "$sum" \
    | openssl pkeyutl -encrypt -pubin -inkey "$PUBKEY" "${OAEP[@]}" -out "$GITHUB_WORKSPACE/sealed/$2.key"
  rm -f "$1"
}

# unseal <sealed/name> <outfile>: unlocks a piece and checks it arrived intact.
unseal() {
  local key kv k iv sum
  key=$(_private_key)
  kv=$(openssl pkeyutl -decrypt -inkey "$key" "${OAEP[@]}" -in "$1.key" 2>/dev/null) || _fail "A piece could not be unlocked"
  read -r k iv sum <<<"$kv"
  openssl enc -d -aes-256-ctr -K "$k" -iv "$iv" -in "$1.bin" -out "$2"
  [ "$(sha256sum "$2" | cut -d' ' -f1)" = "$sum" ] || _fail "A piece was damaged in transit"
  rm -f "$1.bin" "$1.key"
}
