PYTHON_VERSION := $(shell python3 --version 2>&1 | awk '{print $$2}')
REQUIRED_VERSION := 3.9
ifneq ($(wildcard venv/bin/python3),)
	PYTHON=venv/bin/python3
	PIP=venv/bin/pip3
	PYTEST=venv/bin/pytest
else
	PYTHON=python3
	PIP=pip3
	PYTEST=pytest
endif

.PHONY: check_version run format lint test dev-setup venv

check_version:
	@if [ $(PYTHON_VERSION) \< $(REQUIRED_VERSION) ]; then \
		echo "Python version must be greater than 3.9. Current version: $(PYTHON_VERSION)"; \
		exit 1; \
	else \
		echo "Python version is sufficient: $(PYTHON_VERSION)"; \
	fi

venv:
	python3 -m venv venv

run:
	$(PYTHON) src/main.py $(ARGS)

format:
	$(PYTHON) -m black . --exclude venv

lint:
	$(PYTHON) -m pylint src/**/*.py

test:
	@PYTHONPATH=$(PWD)/files/python/src $(PYTEST) tests/

dev-setup:
	$(PIP) install -r requirements-dev.txt
