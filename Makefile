# Автотесты проекта dsc-vfs-drive.
#
# Запуск:
#   make test     # pytest (требует настроенную PostgreSQL из config/settings.json)
#   make lint     # ruff

PYTHON   := .venv/bin/python
PYTEST   := $(PYTHON) -m pytest
RUFF     := .venv/bin/ruff

.PHONY: test lint

test:
	$(PYTEST) -q

lint:
	$(RUFF) check src tests
