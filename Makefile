PY := .venv/bin/python

.PHONY: help setup setup-dev scan fetch-model init start verify test audit-verify capture package clean destroy

help:
	@echo "make setup        create .venv and install pinned dependencies (online, staging step)"
	@echo "make setup-dev    install the pinned security tools (requirements-dev.txt) into .venv (online)"
	@echo "make scan         static/supply-chain scan: bandit, pip-audit, SBOM, detect-secrets -> evidence/security-scans/"
	@echo "make fetch-model  download + verify the pinned model (online, staging step)"
	@echo "make init         create Keychain keys, encrypt documents, set demo passwords"
	@echo "make start        start the protected runtime inside the sandbox (offline)"
	@echo "make verify       run the automated security verification (fresh isolated instance)"
	@echo "make test         run unit/integration tests only"
	@echo "make audit-verify verify the HMAC chain of the live audit log"
	@echo "make capture      optional: per-process packet capture during a query (needs sudo)"
	@echo "make package      build the submission zip (no weights, keys or runtime state)"
	@echo "make clean        remove runtime sockets, caches and verification leftovers"
	@echo "make destroy      delete runtime state and Keychain keys"

setup:
	./scripts/setup.sh

setup-dev:
	$(PY) -m pip install --quiet -r requirements-dev.txt

scan:
	./scripts/security_scan.sh

fetch-model:
	./scripts/fetch_model.sh

init:
	$(PY) -m app.cli init

start:
	./scripts/start.sh

verify:
	$(PY) scripts/verify_security.py

test:
	$(PY) -m pytest -q

audit-verify:
	$(PY) -m app.cli verify-audit

capture:
	./scripts/capture_traffic.sh

clean:
	rm -rf run/*.sock run/verify .verify.noindex .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

destroy:
	$(PY) -m app.cli destroy

package:
	./scripts/package.sh
