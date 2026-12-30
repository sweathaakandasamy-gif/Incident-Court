# Incident Intelligence Agent (Level 1: Observe -> Detect -> Diagnose)

Read-only agentic framework that takes an abnormal signal, investigates logs/config/git/past incidents,
and returns a root cause with confidence and cited evidence. It never modifies any system.

## Quick start
    make setup        # venv + deps + .env
    # put GEMINI_API_KEY in .env
    make run          # runs sample incident inc_001
    make test         # offline tests (masking + sandbox)

## Design principles
- Generic loop + generic tools; no per-incident logic.
- Tools are read-only and path-confined; outputs are masked (secrets/PII).
- All log/commit/ticket text is untrusted DATA (prompt-injection defence, see inc_001).
- Every claim cites evidence IDs retrieved by tools; a validator caps confidence on bad citations.
- Weak evidence -> agent lists missing evidence.

## Adding an incident
Create `data/incidents/<name>/` with `signal.json`, `logs/`, `configs/`, `git_log.txt`, then
`python -m agent.loop data/incidents/<name>`.

## Reproducibility
Model + seed + temperature are in `agent/llm.py`; token/call totals are saved in each trace.
