SHELL := /bin/bash
.DEFAULT_GOAL := help

VENV := .venv
PY := $(VENV)/bin/python
IMAGE ?= cra-agent:dev

.PHONY: help
help: ## List targets
	@grep -E '^[a-z][a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

$(PY): pyproject.toml
	python3.13 -m venv $(VENV)
	$(PY) -m pip install --quiet --upgrade pip
	$(PY) -m pip install --quiet -e '.[dev]'
	@touch $(PY)

.PHONY: install
install: $(PY) ## Create .venv with dev dependencies

.PHONY: test
test: $(PY) ## Run the test suite
	$(VENV)/bin/pytest

.PHONY: lint
lint: $(PY) ## Ruff + mypy
	$(VENV)/bin/ruff check . && $(VENV)/bin/ruff format --check . && $(VENV)/bin/mypy src

.PHONY: check
check: lint test ## Everything CI would run

.PHONY: image
image: ## Build the image for the host architecture
	docker build -t $(IMAGE) .

.PHONY: sast-self
sast-self: image ## Secrets and code checks of this repository into cra-reports/self/
	docker run --rm -v "$(CURDIR)":/workspace $(IMAGE) sast --output-dir cra-reports/self

.PHONY: rules-test
rules-test: image ## Test the agent's semgrep rules against tests/semgrep in the image
	docker run --rm --entrypoint semgrep -v "$(CURDIR)":/src -w /src $(IMAGE) \
		scan --test --metrics off --config src/cra_agent/resources/semgrep tests/semgrep

.PHONY: image-smoke
image-smoke: image ## Check that every bundled tool starts inside the image
	docker run --rm --entrypoint sh $(IMAGE) -c \
		'cra-agent --version && syft version | head -2 && gitleaks version && semgrep --version && nuclei -version 2>&1 | tail -1 && git --version'

BUILDER := cra-multiarch

.PHONY: image-multiarch
image-multiarch: ## Build linux/amd64 + linux/arm64 (no push, result stays in the build cache)
	docker buildx inspect $(BUILDER) >/dev/null 2>&1 || docker buildx create --name $(BUILDER) --driver docker-container
	docker buildx build --builder $(BUILDER) --platform linux/amd64,linux/arm64 -t $(IMAGE) .

.PHONY: sbom-self
sbom-self: image $(PY) ## SBOM of the agent's own image (we follow the CRA ourselves)
	mkdir -p cra-reports/self
	docker save $(IMAGE) -o cra-reports/self/image.tar
	docker run --rm -v "$(CURDIR)/cra-reports/self:/workspace" $(IMAGE) sbom \
		--target docker-archive:image.tar --product-name cra-agent --output-dir . \
		--release-version "$$($(PY) -c 'import cra_agent; print(cra_agent.__version__)')"
	$(PY) -c "import pathlib; pathlib.Path('cra-reports/self/image.tar').unlink()"
