SWG Lab QA — Tier B Manual Scripts (Appliance Linux)
=====================================================

Run on: swg@192.168.122.79 in ~/swg-project

  cd ~/swg-project/scripts/appliance/tier-b-manual
  chmod +x *.sh
  export TIERB_RESULTS=~/swg-project/benchmark-results/tier-b-manual-results.tsv

Non-destructive (OBS):
  ./SWG-OBS-01-grafana-trace.sh
  ./SWG-OBS-04-alertmanager-dedup.sh   # stops promtail briefly (prompt)
  ./SWG-OBS-05-promtail-catchup.sh     # stops promtail briefly (prompt)
  ./SWG-OBS-06-mongo-soak-start.sh     # 24h soak marker only

Maintenance window (HA — prompts before destructive steps):
  ./SWG-HA-04-dlp-stream-reclaim.sh    # kills sidecar-a
  ./SWG-HA-06-cert-rotation-lab.sh    # TLS backup/restore
  ./SWG-HA-07-sentinel-partition.sh   # stops extra sentinels

All at once:
  ./RUN-ALL-APPLIANCE-TIERB.sh

WinVM scripts deploy separately: ../deploy-tier-b-to-winvm.sh
