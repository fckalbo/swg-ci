# W9-2 remote_write entry for one customer destination (design §4.3). Filled by
# scripts/integrations/prometheus_remote_write.py; the host agents build the same entry (tests compare).
# TLS is always verified against the customer's CA: this file has no switch to turn that off, and the
# renderer refuses any key that would. The token and the CA are files, never inline.
name: ${name}
url: ${url}
follow_redirects: false
authorization:
  type: Bearer
  credentials_file: ${secrets_dir}${name}.token
tls_config:
  ca_file: ${secrets_dir}${name}.ca.pem
  min_version: TLS12
