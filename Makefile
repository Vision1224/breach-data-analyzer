PYTHON ?= python3
VENV   ?= .venv

.PHONY: help install test demo fixtures examples clean

help:
	@echo "install   create venv and install the package with dev extras"
	@echo "test      run the automated test suite"
	@echo "demo      run the end-to-end reproducible demonstration"
	@echo "fixtures  regenerate the committed synthetic fixtures"
	@echo "examples  regenerate the reference reports in docs/examples"
	@echo "clean     remove build, cache and demo artifacts"

install:
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/python -m pip install --upgrade pip
	$(VENV)/bin/python -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

demo:
	$(PYTHON) scripts/demo.py

fixtures:
	$(PYTHON) scripts/make_fixtures.py

examples:
	$(PYTHON) scripts/make_examples.py

clean:
	rm -rf build dist .pytest_cache .coverage htmlcov demo/output
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
