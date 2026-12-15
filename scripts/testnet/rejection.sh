#!/usr/bin/env bash
# On-chain evidence that the compliance escrow refuses bad proofs (testnet only).
#
#   USDC=<testnet USDC SAC id> scripts/testnet/rejection.sh
#
# 1. Redeploys compliance-escrow with attempt_release / attempt_release_midnight.
# 2. Deposits 1 USDC with a 15-minute deadline under policy 3 (a copy of the
#    phase 3 Midnight policy 1 with a fresh valid_until).
# 3. Refusal A: the real phase 3 Midnight proof replayed on this escrow
#    -> proof_rejected, code 7 (ContextMismatch). Successful tx, funds stay.
# 4. Refusal B: the same proof with its transfer_id rewritten to this escrow's
#    context -> pins and context pass, the verifier rejects the proof
#    -> proof_rejected, code 10 (InvalidProof). Successful tx, funds stay.
# 5. Failed tx C: `release_midnight` with B's arguments, sent without letting
#    simulation stop it (footprint taken from B). The transaction FAILS on
#    chain and nothing moves.
# 6. After the deadline, `refund` returns the USDC to the payer.
# Every tx hash is appended to scripts/testnet/rejection-run.log.
set -euo pipefail
NET=testnet
SRC=${CAATINGA_SOURCE:-dpo2u-escrow-testnet}
: "${USDC:?set USDC to the testnet USDC SAC contract id}"
cd "$(dirname "$0")/../.."
LOG=scripts/testnet/rejection-run.log
WORK=$(mktemp -d)
log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }
inv() { stellar contract invoke --network "$NET" --source "$SRC" "$@"; }
last_hash() { stellar tx hash --network "$NET" <"$WORK/last.xdr"; }

npm run build
npx ctg deploy compliance_escrow --network "$NET" --source "$SRC" --force -y
ESCROW=$(jq -r .networks.testnet.contracts.compliance_escrow.contractId caatinga.artifacts.json)
GATE=$(jq -r .networks.testnet.contracts.compliance_gate.contractId caatinga.artifacts.json)
ME=$(stellar keys address "$SRC")
log "escrow $ESCROW gate $GATE"

# Policy 3 = policy 1 with valid_until in 30 days.
P1=$(inv --id "$GATE" --send=no -- midnight_policy --policy_id 1)
P3=$(jq -c --argjson v $(( $(date +%s) + 30*86400 )) '.valid_until=$v' <<<"$P1")
inv --id "$GATE" -- set_midnight_policy --policy_id 3 --policy "$P3"
log "set_midnight_policy 3 ok"

DEADLINE=$(( $(date +%s) + 900 ))
ID=$(inv --id "$ESCROW" -- deposit --payer "$ME" --beneficiary "$ME" --token "$USDC" \
  --amount 10000000 --deadline "$DEADLINE" --policy_id 3)
CTX=$(inv --id "$ESCROW" --send=no -- context --id "$ID")
log "deposit escrow $ID context $CTX deadline $DEADLINE"

python3 scripts/testnet/midnight_args.py fixtures/midnight/escrow-bound "$WORK/replay"
python3 scripts/testnet/midnight_args.py fixtures/midnight/escrow-bound "$WORK/rebound" "$CTX"

attempt() { # dir label
  local d=$1
  inv --id "$ESCROW" -- attempt_release_midnight --id "$ID" \
    --proof "$(cat "$d/proof.hex")" --hints-file-path "$d/hints.json" \
    --statement-file-path "$d/statement.json"
}
log "A replay: returned $(attempt "$WORK/replay")"
log "B rebound: returned $(attempt "$WORK/rebound")"

# C: same call as B but to release_midnight, built from B's simulated footprint.
d=$WORK/rebound
inv --id "$ESCROW" --build-only -- attempt_release_midnight --id "$ID" \
  --proof "$(cat "$d/proof.hex")" --hints-file-path "$d/hints.json" \
  --statement-file-path "$d/statement.json" >"$WORK/b.xdr"
stellar tx simulate --network "$NET" --source "$SRC" <"$WORK/b.xdr" >"$WORK/sim.xdr"
# The JSON path of the function name is printed by `stellar tx decode`; check
# it once with `jq 'paths|select(.[-1]=="function_name")'` if the CLI changes.
stellar tx decode <"$WORK/sim.xdr" \
  | jq -c '(.. | objects | select(has("function_name")) | .function_name) |= "release_midnight"' \
  | stellar tx encode >"$WORK/c.xdr"
stellar tx sign --network "$NET" --sign-with-key "$SRC" <"$WORK/c.xdr" >"$WORK/last.xdr"
log "C failed-tx hash $(last_hash)"
stellar tx send --network "$NET" <"$WORK/last.xdr" || log "C rejected on chain (expected)"

log "state after A-C: $(inv --id "$ESCROW" --send=no -- get --id "$ID" | jq -c .state)"
sleep $(( DEADLINE - $(date +%s) + 30 ))
inv --id "$ESCROW" -- refund --id "$ID"
log "refund done; state $(inv --id "$ESCROW" --send=no -- get --id "$ID" | jq -c .state)"
