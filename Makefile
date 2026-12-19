PY ?= .venv/Scripts/python.exe
PORT ?= 8080
DB ?= data/tocsin.db
TOKEN_FILE ?= data/tocsin.token

.PHONY: venv install test lint scenarios bench seed serve compose-config compose-up compose-down clean-temp

venv:
	python -m venv .venv
	$(PY) -m pip install -U pip
	$(PY) -m pip install -e ".[dev]"

install:
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest tests -o addopts='' -q

lint:
	$(PY) -m pyflakes src/tocsin tests scripts

scenarios:
	$(PY) scripts/scenarios.py

seed:
	TOCSIN_DB=$(DB) $(PY) -m tocsin.cli seed --tokens-file $(dir $(DB))demo_tokens.json

serve:
	TOCSIN_DB=$(DB) $(PY) -m uvicorn tocsin.api:create_app --factory --host 127.0.0.1 --port $(PORT)

bench:
	$(PY) scripts/bench.py --base-url http://127.0.0.1:$(PORT) --token-file $(TOKEN_FILE) \
		--concurrency 1,4,8 --read-count 30 --ingest-count 20 --cycle-count 8

compose-config:
	docker compose config

compose-up:
	docker compose up --build -d

compose-down:
	docker compose down
