PY ?= python3
export PYTHONPATH := libs/tallis-common:.

.PHONY: test lint secrets token run package deploy clean

test:
	$(PY) -m pytest -q tests

lint:
	$(PY) -m ruff check .

secrets:                 # needs TALLIS_VAULT_KEY
	$(PY) -m tallis_common.vault show secrets.enc.json

token:                   # service token for ops-api
	$(PY) -m tallis_common.auth mint --bundle secrets.enc.json --scope "recon:read merchants:read"

run:
	$(PY) lambda_function.py events/sample-sqs.json

package:
	./deploy/deploy-notify.sh --build-only

deploy:
	./deploy/deploy-notify.sh

clean:
	rm -rf build dist .pytest_cache
	find . -name __pycache__ -prune -exec rm -rf {} +
