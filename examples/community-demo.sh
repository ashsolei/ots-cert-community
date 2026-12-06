#!/bin/sh
set -eu
umask 077

# Use the checkout's CLI without installing a package.
CDPATH= cd -P "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
dir=$(mktemp -d "${TMPDIR:-/tmp}/otscert-demo.XXXXXXXX")
trap 'rm -rf -- "$dir"' 0
trap 'exit 1' HUP INT TERM

wallet=$dir/wallet.sqlite
key=$dir/public.key
message=$dir/message
sig=$dir/message.sig

# The verifier keeps the public key from keygen, not from the signed message.
python3 -m otscert keygen --wallet "$wallet" --public-key "$key"
printf 'Release 1\n' > "$message"
python3 -m otscert sign --wallet "$wallet" --message "$message" --signature "$sig"

verify() {
    python3 -m otscert verify --public-key "$key" --message "$message" --signature "$sig"
}
printf 'Original message: '
verify

printf 'Release 2\n' > "$message"
status=0
verify > /dev/null || status=$?
if [ "$status" -ne 1 ]; then
    printf 'Changed message: expected exit 1, got %s\n' "$status" >&2
    exit 1
fi
printf 'Changed message: rejected (exit 1)\n'

# A fresh output path ensures the existing signature is not the reason for refusal.
status=0
python3 -m otscert sign --wallet "$wallet" --message "$message" \
    --signature "$dir/second.sig" || status=$?
if [ "$status" -ne 2 ] || [ -e "$dir/second.sig" ]; then
    printf 'Expected the spent wallet to refuse a second signature (got exit %s)\n' "$status" >&2
    exit 1
fi
printf 'Spent wallet: no second signature (exit 2)\n'
