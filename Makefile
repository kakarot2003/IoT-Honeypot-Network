# Local convenience targets. On the server, setup.sh installs cron jobs that run the same steps.
PY      ?= python3
LOGS    ?= sample_data/cowrie_sample.json
DATA    ?= data

.PHONY: help install dev demo pipeline report ips dashboard test lint sample clean

help:          ## list targets
	@grep -E '^[a-z]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

install:       ## runtime dependencies
	$(PY) -m pip install -r requirements.txt

dev:           ## runtime + test/lint dependencies
	$(PY) -m pip install -r requirements-dev.txt

pipeline:      ## parse logs -> sessions -> IoCs + feed (LOGS=... to use real logs)
	$(PY) scripts/log_parser.py --input $(LOGS) --out $(DATA)/sessions.csv
	$(PY) scripts/ioc_extractor.py --sessions $(DATA)/sessions.csv --out $(DATA)/iocs.json --feed $(DATA)/ioc_feed.csv

ips:           ## IPS dry run against LOGS (never touches the firewall)
	$(PY) scripts/ips_blocker.py --input $(LOGS) --state $(DATA)/blocked.json

report: pipeline ## Markdown threat report -> data/report.md
	$(PY) scripts/report.py --iocs $(DATA)/iocs.json --blocked $(DATA)/blocked.json --out $(DATA)/report.md

demo: report ips ## full offline demo on the synthetic sample
	@echo "\nNow run 'make dashboard' and open http://127.0.0.1:5000"

dashboard:     ## serve the dashboard on 127.0.0.1:5000
	HONEYPOT_DATA=$(abspath $(DATA)) $(PY) dashboard/app.py

test:          ## run the test suite
	$(PY) -m pytest -q

lint:          ## ruff + shellcheck
	ruff check .
	shellcheck scripts/setup.sh scripts/check_isolation.sh

sample:        ## regenerate the synthetic sample (deterministic)
	$(PY) sample_data/make_sample.py

clean:         ## delete data/ (on a live server this also wipes IPS state: local use only)
	rm -rf $(DATA) .pytest_cache .ruff_cache
