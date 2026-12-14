#!/usr/bin/env bash
set -euo pipefail
echo "== leaf"
openssl x509 -in /home/swg/swg-project/certs/codesign-leaf.crt -noout -subject -issuer -ext extendedKeyUsage,keyUsage || true
echo "== pfx"
ls -l /home/swg/lab-secrets/swg-codesign.pfx /home/swg/lab-secrets/swg-codesign.pass /home/swg/swg-project/certs/codesign-leaf.crt
echo "== eku python"
python3 - <<'PY'
from pathlib import Path
from cryptography import x509
c=x509.load_pem_x509_certificate(Path("/home/swg/swg-project/certs/codesign-leaf.crt").read_bytes())
print("CN", c.subject)
print("issuer", c.issuer)
print("eku", c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
PY
