package amastan.policy

# Lab demo Rego — sidecar POSTs JSON {user,group,host,method,device}.
# Never expose OPA :8181 on LAN; Admin/Wasm talk only to sidecar.

default allow = false

deny_hosts = {"evil.example", "malware.invalid"}

allow {
	not deny_hosts[input.host]
}
