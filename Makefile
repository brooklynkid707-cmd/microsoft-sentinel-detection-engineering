.PHONY: all install validate lint coverage convert simulate samples test clean

PY ?= python3

all: validate lint coverage convert simulate test

install:
	pip install --break-system-packages -r requirements.txt

validate:
	$(PY) tools/validate_rules.py analytics-rules hunting-queries

lint:
	$(PY) tools/kql_lint.py analytics-rules hunting-queries

coverage:
	$(PY) tools/attack_coverage.py --rules analytics-rules --hunting hunting-queries \
		--markdown docs/ATTACK-COVERAGE.md --navigator docs/navigator-layer.json

convert:
	$(PY) tools/yaml_to_arm.py --rules analytics-rules --out deploy/generated/analytics-rules.json \
		--bicep-array deploy/generated/rules-array.json --hunting hunting-queries --hunting-array deploy/generated/hunting-array.json

samples:
	$(PY) scripts/generate_sample_data.py --out samples

simulate:
	$(PY) tools/simulate.py --samples samples --rules analytics-rules

test:
	$(PY) -m pytest -q

clean:
	rm -rf .pytest_cache tests/__pycache__ tools/__pycache__ scripts/__pycache__
