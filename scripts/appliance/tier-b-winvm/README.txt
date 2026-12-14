SWG Lab QA — Tier B Manual Scripts (WinVM01)
============================================

Location (after deploy):
  Desktop:  C:\Users\Administrateur\Desktop\SWG-Lab-TierB\
  Shared:   C:\ProgramData\AI-SWG\lab-qa\tier-b\

Prerequisites:
  - System proxy enabled -> 192.168.122.79:80
  - Pilot agent enrolled (run verify-winvm-agent from Linux workstation if needed)
  - curl.exe available (Windows 10+)

Quick run (PowerShell as Administrateur):
  cd $env:USERPROFILE\Desktop\SWG-Lab-TierB
  Set-ExecutionPolicy -Scope Process Bypass
  .\RUN-ALL-WINVM-TIERB.ps1

Individual scripts:
  .\SWG-ML-01-DLP-Upload.ps1      — fake PAN/SSN JSON upload via proxy
  .\SWG-ML-05-Keyword-Evasion.ps1  — split-keyword POST probe
  .\SWG-POL-09-Goblin-RBI.ps1        — risky URL + manual browser RBI check

Results append to: tier-b-results.tsv and tier-b-run.log in this folder.

Appliance-only tests (OBS/HA) run on Linux appliance — see TIER-B-EXECUTE-GUIDE.md on workstation.
