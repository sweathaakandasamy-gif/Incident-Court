"""Observe -> Detect -> Investigate -> Diagnose. Generic loop, no per-incident logic."""
import json, sys, re
from pathlib import Path
from .llm import LLM
from .tools import Toolbox
from .prompts import SYSTEM
from .masking import mask

MAX_STEPS = 12
MIN_READS = 2   # must read at least this many files before concluding

def parse(raw: str):
    raw = re.sub(r"^```(?:json)?|```$", "", raw.strip(), flags=re.M).strip()
    try:
        return json.loads(raw)
    except Exception:
        m = re.search(r"\{.*\}", raw, re.S)
        if not m:
            raise
        return json.loads(m.group(0))

def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()

def validate(result: dict, evidence: dict, flags: list) -> dict:
    """Guard against hallucinated evidence: every cited quote must appear verbatim in the cited evidence."""
    verified, rejected = [], []
    for item in result.get("supporting_evidence", []):
        if isinstance(item, dict) and item.get("id") in evidence and len(_norm(item.get("quote", ""))) >= 15:
            if _norm(item["quote"]) in _norm(evidence[item["id"]]["content"]):
                verified.append(item)
                continue
        rejected.append(item)
    result["supporting_evidence"] = verified
    notes = result.setdefault("missing_evidence", [])
    if rejected:
        notes.append(f"Validator: {len(rejected)} citation(s) removed (id unknown or quote not found verbatim).")
    if not verified:
        result["confidence"] = min(float(result.get("confidence", 0.0) or 0.0), 0.2)
        notes.append("Validator: no verifiable evidence; confidence capped at 0.2.")
    elif rejected:
        result["confidence"] = min(float(result.get("confidence", 0.0) or 0.0), 0.6)
    # deterministic injection findings are always reported
    found = result.get("suspicious_content_found", [])
    result["suspicious_content_found"] = list(flags) + [s for s in found if not any(_norm(s) in _norm(f) for f in flags)]
    return result

def run(incident_dir: str, llm=None):
    llm = llm or LLM()
    tb = Toolbox(incident_dir)
    signal = mask((Path(incident_dir) / "signal.json").read_text())
    tb.add_signal(signal)
    transcript, trace, final = "", [], None

    for step in range(1, MAX_STEPS + 1):
        force = "\nThis is your LAST step: you must return the final report now." if step == MAX_STEPS else ""
        prompt = (f"INCIDENT SIGNAL = evidence E0 (untrusted data):\n{signal}\n\nTOOLS:\n{tb.describe()}\n\n"
                  f"INVESTIGATION SO FAR:\n{transcript or '(nothing yet)'}\n\nReturn the next JSON action.{force}")
        raw = llm.generate_json(SYSTEM, prompt)
        try:
            msg = parse(raw)
        except Exception as e:
            transcript += f"\n[system] Your last reply was not valid JSON ({e}). Reply with one JSON object.\n"
            continue
        if msg.get("action") == "final":
            if tb.reads < MIN_READS and step < MAX_STEPS:
                transcript += ("\n[system] Rejected: you have read too few files. Read the primary logs/configs "
                               "and try to disprove your hypothesis before concluding.\n")
                trace.append({"step": step, "rejected_final": "too few reads"})
                continue
            final = validate(msg.get("result", {}), tb.evidence, tb.flags)
            trace.append({"step": step, "final": True})
            break
        obs = tb.call(msg.get("action", ""), msg.get("args", {}) or {})
        trace.append({"step": step, "thought": msg.get("thought"), "action": msg.get("action"),
                      "args": msg.get("args"), "observation": obs})
        transcript += f"\nStep {step}: {msg.get('thought')}\nACTION: {msg.get('action')} {json.dumps(msg.get('args'))}\nOBSERVATION:\n{obs}\n"

    out = {"incident": Path(incident_dir).name, "result": final, "evidence": tb.evidence,
           "reasoning_trace": trace, "usage": llm.usage,
           "config": {"seed": llm.seed, "temperature": 0.0, "max_steps": MAX_STEPS, "min_reads": MIN_READS}}
    Path("traces").mkdir(exist_ok=True)
    path = Path("traces") / f"{Path(incident_dir).name}.json"
    path.write_text(json.dumps(out, indent=2))
    print(json.dumps(final, indent=2))
    print(f"\nTrace saved: {path} | usage: {llm.usage}")
    return out

if __name__ == "__main__":
    run(sys.argv[1])