#!/usr/bin/env bash
# D2: Goblin's :4443 certificate is re-issued by the appliance CA at stack start (clients
# trust that CA for HTTPS inspection), keeping its key and names; idempotent; the CA
# becomes the sidecar's hop pin and goblin-control's trust anchor.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { printf 'test_goblin_tls_ca_signed: %s\n' "$*" >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/goblintls.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
root="$tmp/opt"; gdir="$tmp/etc-goblin"; mkdir -p "$root/certs" "$root/config/goblin" "$gdir"
mkdir -p "$root/scripts/appliance"; ln -s "$REPO_ROOT/scripts/appliance/stack-prepare" "$root/scripts/appliance/stack-prepare"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$root/certs/ca.key" -out "$root/certs/ca.crt" -days 30 \
  -subj "/CN=Test Appliance CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
san="DNS:goblin-control,DNS:localhost,IP:127.0.0.1,IP:10.0.3.15,DNS:admin.amastan.lab"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$gdir/tls.key" -out "$gdir/tls.crt" -days 30 -subj /CN=goblin-hop \
  -addext "subjectAltName=$san" 2>/dev/null
cp "$gdir/tls.crt" "$gdir/hop-ca.crt"; cp "$gdir/tls.crt" "$root/config/goblin/hop-ca.crt"
key_before=$(openssl pkey -in "$gdir/tls.key" -pubout | sha256sum)
run() {
  bash -c "set -euo pipefail; log() { :; }; die() { echo \"\$*\" >&2; exit 1; }
    ROOT='$root' GOBLIN_PROD_DIR='$gdir'
    # The prepare step's helpers ship beside the library, under ROOT (linked below; ruling W9-1
    # GATE-EXEC: AMASTAN_STACK_PREPARE_DIR is test-gated, the library uses the fixed place).
    source '$REPO_ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh'
    log() { :; }
    prep_goblin_tls"
}
run || die "prep_goblin_tls failed"
openssl verify -CAfile "$root/certs/ca.crt" "$gdir/tls.crt" >/dev/null || die "Goblin certificate is not issued by the appliance CA"
got=$(openssl x509 -in "$gdir/tls.crt" -noout -ext subjectAltName | tail -n 1 | sed 's/IP Address:/IP:/g; s/[[:space:]]//g')
[[ $got == "$san" ]] || die "names changed: $got"
[[ $(openssl x509 -in "$gdir/tls.crt" -pubkey -noout | sha256sum) == "$key_before" ]] || die "key changed"
for f in "$gdir/ca.crt" "$gdir/hop-ca.crt" "$root/config/goblin/hop-ca.crt"; do
  cmp -s "$f" "$root/certs/ca.crt" || die "$f is not the appliance CA"
done
before=$(sha256sum "$gdir/tls.crt"); run; [[ $(sha256sum "$gdir/tls.crt") == "$before" ]] || die "second run re-issued the certificate"
echo "test_goblin_tls_ca_signed: OK"
