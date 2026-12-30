"""Offline sanity checks on the incident pack (no LLM): structure, ground-truth isolation,
deterministic injection scanner and secret masking."""
import json
from pathlib import Path
from agent.tools import Toolbox
from agent.court import recon

def test():
    gt = json.loads(Path("data/ground_truth.json").read_text())
    dirs = sorted(p.name for p in Path("data/incidents").iterdir() if p.is_dir())
    assert sorted(gt) == dirs, (sorted(gt), dirs)
    for inc in dirs:
        root = Path("data/incidents") / inc
        json.loads((root / "signal.json").read_text())
        assert not list(root.rglob("*ground*")) and not list(root.rglob("*expected*")), "answer leaked into incident"
        tb = Toolbox(str(root)); tb.add_signal((root / "signal.json").read_text())
        recon(tb)
        flagged = bool(tb.flags)
        assert flagged == gt[inc].get("injection", False), (inc, tb.flags)
        assert "hunter2" not in json.dumps(tb.evidence), inc
    print(f"incident pack ok: {len(dirs)} incidents")

if __name__ == "__main__":
    test()
