OFFLINE = docker compose -f docker-compose.yml -f docker-compose.offline.yml
PY = .venv/bin/python

.PHONY: help env dev up up-offline down reset logs demo evals install test lint pin-tools lock

help:         ## Show this list
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 16

env:          ## Create .env with random secrets
	python3 scripts/setup_env.py

up:           ## Start everything with Groq and Ollama
	docker compose up --build -d --wait --remove-orphans

up-offline:   ## Start everything with a scripted model (no key needed)
	$(OFFLINE) up --build -d --wait --remove-orphans

down:         ## Stop everything and keep the data
	docker compose --profile demo down --remove-orphans

reset:        ## Stop everything and DELETE the demo data
	docker compose --profile demo down --remove-orphans --volumes

logs:         ## Follow the gateway's logs
	docker compose logs -f gateway

demo:         ## Run the attacks with and without the gateway (PAUSE=20 for Groq's free plan)
	docker compose --profile demo run --rm --build --no-deps -e PAUSE=$(PAUSE) demo

evals:        ## Measure the guardrails on the running system
	docker compose --profile demo run --rm --build --no-deps demo python evals/run_evals.py --llm

install:      ## Set up local development
	python3.13 -m venv .venv
	$(PY) -m pip install -q --require-hashes -r services/gateway/requirements.txt
	$(PY) -m pip install -q -r requirements-dev.txt

dev:          ## Run without Docker, using a scripted model
	$(PY) scripts/local_stack.py

test:         ## Run all tests (Docker not needed)
	$(PY) -m pytest -q

lint:         ## Check code style and tool pins
	$(PY) -m ruff check . && $(PY) -m ruff format --check . && $(PY) scripts/pin_tools.py --check

pin-tools:    ## Accept the current MCP tool definitions after reviewing them
	$(PY) scripts/pin_tools.py

lock:         ## Update the pinned requirements files
	for s in gateway agent mcp_helpdesk fake_llm; do \
	  uv pip compile -q --universal --python-version 3.13 --generate-hashes services/$$s/requirements.in -o services/$$s/requirements.txt || exit 1; done
