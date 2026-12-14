.PHONY: help build test test-contracts test-cli lint fmt abi samples gas demo docker-demo clean

PY := .venv/bin/python

help:            ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

.venv:
	python3 -m venv .venv && .venv/bin/pip install -q -e "cli[dev]"

build:           ## Compile the contract
	forge build

test: test-contracts test-cli  ## Run every test

test-contracts:  ## Unit, fuzz and invariant tests
	forge test

test-cli: .venv  ## CLI unit and end-to-end tests (starts its own Anvil)
	$(PY) -m pytest cli -q

lint: .venv      ## Format checks and linters
	forge fmt --check
	.venv/bin/ruff check cli scripts
	.venv/bin/ruff format --check cli

fmt: .venv       ## Apply formatting
	forge fmt
	.venv/bin/ruff format cli

abi:             ## Copy the compiled ABI into the CLI and the verifier
	./scripts/export-abi.sh

samples:         ## Regenerate the fictional demo certificates
	python3 scripts/make_samples.py

gas: .venv       ## Measure gas on a local chain and rewrite docs/GAS.md
	$(PY) scripts/gas_report.py

demo:            ## Local demo without Docker on http://localhost:8080
	./scripts/demo.sh

docker-demo:     ## Same demo with Docker Compose
	docker compose up --build

clean:
	forge clean
	rm -rf web/runtime cli/*.egg-info .pytest_cache
