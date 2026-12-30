PY=.venv/bin/python

setup:
	python3 -m venv .venv
	.venv/bin/pip install -r requirements.txt
	@test -f .env || cp .env.example .env
	@echo "Done. Put your GEMINI_API_KEY in .env, then: make run"

run:
	$(PY) -m agent.loop data/incidents/inc_001

test:
	$(PY) -m tests.test_offline
