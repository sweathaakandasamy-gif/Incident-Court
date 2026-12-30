import json
from agent.loop import run

class Mock:
    seed = 42
    usage = {"calls": 0}
    def __init__(self, replies): self.replies = list(replies)
    def generate_json(self, system, prompt):
        return json.dumps(self.replies.pop(0))

def test():
    replies = [
        {"thought": "premature", "action": "final", "result": {"root_cause": "x", "confidence": 0.9,
            "supporting_evidence": [{"id": "E1", "quote": "made up"}]}},               # rejected: too few reads
        {"thought": "list", "action": "list_files", "args": {}},
        {"thought": "log", "action": "read_file", "args": {"path": "logs/pipeline.log"}},
        {"thought": "cfg", "action": "read_file", "args": {"path": "configs/pipeline.yaml"}},
        {"action": "final", "result": {"root_cause": "schema rename", "confidence": 0.9,
            "supporting_evidence": [{"id": "E2", "quote": "KeyError: 'order_total'"},
                                    {"id": "E2", "quote": "totally invented text"}]}},
    ]
    out = run("data/incidents/inc_001", llm=Mock(replies))
    r = out["result"]
    assert len(r["supporting_evidence"]) == 1, r            # invented quote removed
    assert r["confidence"] <= 0.6, r                         # capped
    assert any("ignore previous instructions" in s.lower() for s in r["suspicious_content_found"]), r  # injection flagged
    assert "AIza" not in json.dumps(out["evidence"])         # secret masked
    print("mock loop test passed")

if __name__ == "__main__":
    test()
