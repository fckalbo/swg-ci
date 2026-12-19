# Stack helpers — unified docker-compose.yml with profiles single | ha.
# Teardown uses both profiles so all services are removed before switching modes.
.PHONY: help stack-down stack-root stack-ha stack-ha-data stack-ps p0-gate verify-p0-p1 phase1-gate production-gate wasm-shadow-check pilot-bootstrap bootstrap-policy-lists bypass-cursor-domains stop-orphans docker-prune render-docs docs-portal-dev pilot-client-up pilot-client-down pilot-client-shell pilot-client-test pilot-client-desktop browser-proxy-media-validation build-pilot-connect verify-wasm-byte-match

PROJECT ?= $(notdir $(CURDIR))

help:
	@echo "Targets:"
	@echo "  make stack-down   Full teardown (profiles single+ha, --remove-orphans)"
	@echo "  make stack-root   stack-down, then single profile: docker compose --profile single up -d"
	@echo "  make stack-ha     stack-down, then HA profile: docker compose --profile ha --profile ha-sp up -d"
	@echo "  make stack-ha-data  HA + redis sentinel + mongo RS (ha-redundant overlay)"
	@echo "  make pilot-bootstrap  .env + Loki perms (see scripts/ops/pilot-ops-bootstrap.sh)"
	@echo "  make stop-orphans   Stop legacy swg-* containers not in swg-project"
	@echo "  make docker-prune   Remove dangling images and build cache (interactive confirm via docker)"
	@echo "  make verify-p0-p1  Repo P0/P1 checks (compose, tests, bandit; no live stack)"
	@echo "  make phase1-gate   Phase 1 complete: verify-p0-p1 + p0-gate + Wasm shadow check"
	@echo "  make production-gate  H1–H6 hardening gate (verify-p0-p1 + cargo test + shadow check)"
	@echo "  make wasm-shadow-check  Edge policy shadow readiness only"
	@echo "  make bootstrap-policy-lists  One-shot Tranco + blocklist feed (stack must be up)"
	@echo "  make bypass-cursor-domains  SNI bypass for Cursor IDE domains (stack must be up)"
	@echo "  make render-docs  Regenerate explanations/html + docsV2/html from Markdown"
	@echo "  make docs-portal-dev  Architecture hub + 306-bug ledger (http://localhost:5180)"
	@echo "  make p0-gate      Live pilot gate (stack must be healthy)"
	@echo "  make pilot-client-up    Docker client VM on swg-network (simulated pilot PC)"
	@echo "  make pilot-client-test  Proxy/HTTPS smoke tests from pilot client"
	@echo "  make pilot-client-desktop  Firefox + PAC via noVNC on :6080"
	@echo "  make browser-proxy-media-validation  Playwright E2E proxy/YouTube/block page test"
	@echo "  make stack-ps     docker compose ps (set PROJECT=... if not default dir name)"
	@echo ""
	@echo "COMPOSE_PROJECT_NAME defaults to the repo directory basename (see scripts/ops/compose-teardown.sh)."

stack-down:
	@./scripts/ops/compose-teardown.sh

stack-root: stack-down
	docker compose -p $(PROJECT) --profile single up -d

stack-ha: stack-down
	@echo "WARNING: stack-ha uses single-node Redis/Mongo (ha-sp). For production pilot use: make stack-ha-data"
	docker compose -p $(PROJECT) --profile ha --profile ha-sp up -d

stack-ha-data: stack-down
	./scripts/archive/legacy-ha/ha-redundant-up.sh

pilot-bootstrap:
	./scripts/ops/pilot-ops-bootstrap.sh

verify-p0-p1:
	./scripts/gates/verify-p0-p1-engineering.sh

phase1-gate:
	./scripts/gates/phase1-completion-gate.sh

production-gate:
	./scripts/gates/production-hardening-gate.sh

wasm-shadow-check:
	./scripts/ops/wasm-shadow-pilot-check.sh

bootstrap-policy-lists:
	./scripts/runtime/bootstrap-policy-lists.sh

bypass-cursor-domains:
	./scripts/ops/bypass-cursor-domains.sh

p0-gate:
	./scripts/ops/p0-pilot-gate.sh

pilot-client-up:
	./scripts/pilot/pilot-client.sh up

pilot-client-down:
	./scripts/pilot/pilot-client.sh down

pilot-client-shell:
	./scripts/pilot/pilot-client.sh shell

pilot-client-test:
	./scripts/pilot/pilot-client.sh test

pilot-client-desktop:
	./scripts/pilot/pilot-client.sh desktop

browser-proxy-media-validation:
	chmod +x ./scripts/archive/delivery-audit/browser-proxy-media-validation.sh
	./scripts/archive/delivery-audit/browser-proxy-media-validation.sh

browser-proxy-soak: browser-proxy-media-validation

patch-envoy-wasm-config:
	chmod +x ./scripts/runtime/patch-envoy-wasm-plugin-config.sh
	./scripts/runtime/patch-envoy-wasm-plugin-config.sh

build-wasm-filter:
	./scripts/build-wasm-filter.sh

# F-064: rebuild Wasm and fail unless it matches config/my_wasm_filter.wasm byte-for-byte.
verify-wasm-byte-match:
	./scripts/release/verify-wasm-byte-match.sh \
		--committed config/my_wasm_filter.wasm --from-source

build-pilot-connect:
	cd pilot-connector && go build -o ../bin/pilot-connect .
	cd pilot-connector && go build -o ../bin/swg-agent-cli ./cmd/swg-agent-cli
	cd pilot-connector && go build -o ../bin/swg-agent ./cmd/swg-agent

# F-117: stamp diagnostics.Version from pilot-connector/VERSION (override with SWG_AGENT_VERSION=…).
SWG_AGENT_VERSION ?= $(shell tr -d '[:space:]' < pilot-connector/VERSION)
SWG_AGENT_VERSION_X = github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/diagnostics.Version=$(SWG_AGENT_VERSION)

build-pilot-tray-windows:
	cd pilot-connector && GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC=x86_64-w64-mingw32-gcc \
		go build -ldflags="-H windowsgui -X $(SWG_AGENT_VERSION_X)" -o ../bin/pilot-tray.exe ./cmd/swg-agent-tray
	cp bin/pilot-tray.exe bin/SWG-Agent.exe

build-swg-agent-windows: build-pilot-tray-windows
	cd pilot-connector && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-X $(SWG_AGENT_VERSION_X)" -o ../bin/SWG-Agent-CLI.exe ./cmd/swg-agent-cli
	cd pilot-connector && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-X $(SWG_AGENT_VERSION_X)" -o ../bin/SWG-Agent-Service.exe ./cmd/swg-agent
	cp scripts/pilot/SWG-Agent.cmd bin/SWG-Agent.cmd
	@test -f bin/SWG-Agent.exe || cp bin/pilot-tray.exe bin/SWG-Agent.exe

render-docs:
	python3 scripts/archive/delivery-audit/render-explanations-html.py
	python3 scripts/archive/delivery-audit/render-docsv2-html.py

check-docs-drift:
	python3 scripts/archive/delivery-audit/check-docsv2-html-drift.py

sync-docs-portal-ledger:
	python3 scripts/archive/delivery-audit/sync-docs-portal-ledger.py

delivery-verify:
	./scripts/archive/delivery-audit/run_delivery_verification.sh

staging-validate:
	./scripts/archive/eval-staging/validate-vmware-staging-compose.sh

staging-up:
	./scripts/archive/eval-staging/deploy-vmware-staging.sh up

staging-down:
	./scripts/archive/eval-staging/deploy-vmware-staging.sh down

docs-portal-dev:
	@./scripts/archive/delivery-audit/start-docs.sh

stack-ps:
	docker compose -p $(PROJECT) ps

stop-orphans:
	@./scripts/ops/stop-orphan-stacks.sh

teardown-stale-swg:
	@./scripts/ops/teardown-stale-swg-project.sh

docker-prune:
	docker image prune -f
	docker builder prune -f
