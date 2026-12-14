# Amastan lab Windows VMs

Hypervisor-side contract for **one** AD server and **one** Win11 client.

| Role | libvirt | Hostname | IP | Creds |
|------|---------|----------|----|-------|
| DC | `amastan-dc01` | `DC01` | `192.168.122.20` | `CORP\Administrator` / `CHANGE_ME_LAB_PASSWORD` |
| Client | `amastan-win11-01` | `WIN11-01` | `192.168.122.21` | local `WIN11-01\Administrator` / `CHANGE_ME_LAB_PASSWORD`; users `CORP\user.dave` / `Lab!Pass2026#Xk9` |

Domain: `corp.amastan.local` (NetBIOS `CORP`). OU: `Amastan-Lab`.
DC OS: **Windows Server 2019** Standard Desktop (`iso/en-us_windows_server_2019_x64_full.iso` from LabDocs).

Do not create WinVM02. Appliance stays `.78` mgmt / `.79` data.

```bash
# On the hypervisor
./scripts/host/fetch-amastan-lab-isos.sh
sudo ./scripts/host/prepare-amastan-lab-network.sh
./scripts/host/create-amastan-lab-vms.sh
# wait for unattended setup (30–60 min)
./scripts/host/bootstrap-amastan-lab.sh
./scripts/host/enroll-amastan-win11.sh
```

On appliance after DC LDAP is open:

```bash
./scripts/appliance/configure-lab-ldap.sh
```
