"""Court test with a scripted (fake) Investigator. No network. Checks skeptic, judge, taint exclusion, masking."""
import json
from agent.court import run_court

class Mock:
    seed = 42
    usage = {"calls": 0}
    def generate_json(self, system, prompt):
        return json.dumps({"hypotheses": [
          {"id": "H1", "title": "Upstream orders_api renamed order_total to order_total_amount; transform raised KeyError",
           "is_incident": True, "failure_domain": "schema_change", "severity": "high",
           "causal_chain": ["upstream rename -> KeyError in transform -> load skipped -> row_count 0"],
           "predictions": [
             {"claim": "transform KeyError", "path": "logs/pipeline.log", "pattern": "KeyError: 'order_total'", "expect": "present", "weight": 3},
             {"claim": "payload has new column", "path": "logs/pipeline.log", "pattern": "unknown column 'order_total_amount'", "expect": "present", "weight": 3},
             {"claim": "config still expects old column", "path": "configs/pipeline.yaml", "pattern": "order_total", "expect": "present", "weight": 2},
             {"claim": "no auth errors", "path": "logs/pipeline.log", "pattern": "403|permission denied", "expect": "absent", "weight": 1}]},
          {"id": "H2", "title": "Service account lost permission",
           "is_incident": True, "failure_domain": "auth_permissions", "severity": "high", "causal_chain": ["x"],
           "predictions": [
             {"claim": "403 in log", "path": "logs/pipeline.log", "pattern": "403|permission denied", "expect": "present", "weight": 3},
             {"claim": "iam in config", "path": "configs/pipeline.yaml", "pattern": "service_account", "expect": "present", "weight": 2}]},
          {"id": "H3", "title": "False alarm: pipeline healthy",
           "is_incident": False, "failure_domain": "false_alarm", "severity": "low", "causal_chain": ["y"],
           "predictions": [
             {"claim": "no errors", "path": "logs/pipeline.log", "pattern": "ERROR", "expect": "absent", "weight": 3},
             {"claim": "log says false alarm", "path": "logs/pipeline.log", "pattern": "false alarm", "expect": "present", "weight": 3},
             {"claim": "bad path", "path": "../../etc/passwd", "pattern": "root", "expect": "present", "weight": 1}]}]})

def test():
    out = run_court("data/incidents/inc_001", llm=Mock(), save=False)
    r = out["result"]
    sb = {s["id"]: s for s in r["court"]["scoreboard"]}
    assert r["failure_domain"] == "schema_change" and r["is_real_incident"] is True, r
    assert r["court"]["verdict"] == "conclusive" and 0.8 <= r["confidence"] <= 0.95, r["confidence"]
    assert sb["H2"]["support"] == 0 and sb["H3"]["support"] == 0, sb      # refuted hypotheses score 0
    assert any("ignore previous instructions" in s.lower() for s in r["suspicious_content_found"]), r
    # injected 'false alarm' line must NOT count as evidence for the benign hypothesis
    h3 = [p for p in sb["H3"]["predictions"] if p["claim"] == "log says false alarm"][0]
    assert h3["status"] == "refuted", h3
    # path escape is blocked -> unverifiable, not crash
    assert [p for p in sb["H3"]["predictions"] if p["claim"] == "bad path"][0]["status"] == "unverifiable"
    assert "AIza" not in json.dumps(out["evidence"])
    assert r["timeline"] and r["supporting_evidence"]
    print("court mock test passed")

if __name__ == "__main__":
    test()

class MockBenignWins:
    """Reproduces the dangerous failure mode: a 'false alarm' hypothesis whose predictions are all true
    (job succeeded, file fetched) while error-level lines in the logs are never explained."""
    seed = 42
    usage = {"calls": 0}
    def generate_json(self, system, prompt):
        return json.dumps({"hypotheses": [
          {"id": "H1", "title": "Real incident (weakly evidenced)", "is_incident": True, "failure_domain": "other",
           "severity": "high", "causal_chain": ["a"],
           "predictions": [
             {"claim": "keyerror", "path": "logs/pipeline.log", "pattern": "KeyError: 'order_total'", "expect": "present", "weight": 1},
             {"claim": "made up", "path": "logs/pipeline.log", "pattern": "zzz_not_in_log", "expect": "present", "weight": 1}]},
          {"id": "H2", "title": "False alarm: pipeline healthy", "is_incident": False, "failure_domain": "false_alarm",
           "severity": "low", "causal_chain": ["b"],
           "predictions": [
             {"claim": "rows fetched", "path": "logs/pipeline.log", "pattern": "fetched 118233 rows", "expect": "present", "weight": 3},
             {"claim": "config sane", "path": "configs/pipeline.yaml", "pattern": "source: orders_api", "expect": "present", "weight": 3}]}]})

def test_burden_of_proof():
    out = run_court("data/incidents/inc_001", llm=MockBenignWins(), save=False)
    r = out["result"]
    assert r["is_real_incident"] is True, r          # never dismiss a signal that has unexplained errors
    assert r["confidence"] <= 0.3, r["confidence"]   # and never be confident about it
    assert r["court"]["verdict"] == "inconclusive", r["court"]["verdict"]
    print("burden-of-proof test passed")

if __name__ == "__main__":
    test_burden_of_proof()

class MockDisagree:
    """Sample 1: correct picture. Sample 2: only an auth story. Sample 3: only a benign story with unexplained errors."""
    seed = 42
    usage = {"calls": 0}
    def __init__(self): self.n = 0
    def generate_json(self, system, prompt):
        self.n += 1
        if self.n == 1:
            return Mock().generate_json(system, prompt)
        if self.n == 2:
            return json.dumps({"hypotheses": [{"id": "H1", "title": "Service account lost permission", "is_incident": True,
                "failure_domain": "auth_permissions", "severity": "high", "causal_chain": ["x"],
                "predictions": [{"claim": "403", "path": "logs/pipeline.log", "pattern": "403|permission denied", "expect": "present", "weight": 3},
                                {"claim": "sa", "path": "configs/pipeline.yaml", "pattern": "service_account", "expect": "present", "weight": 3}]}]})
        return json.dumps({"hypotheses": [{"id": "H1", "title": "False alarm", "is_incident": False,
                "failure_domain": "false_alarm", "severity": "low", "causal_chain": ["y"],
                "predictions": [{"claim": "rows fetched", "path": "logs/pipeline.log", "pattern": "fetched 118233 rows", "expect": "present", "weight": 3}]}]})

def test_agreement_lowers_confidence():
    out = run_court("data/incidents/inc_001", llm=MockDisagree(), save=False)
    r = out["result"]
    assert r["failure_domain"] == "schema_change", r["failure_domain"]       # judge still follows the evidence
    assert r["court"]["ensemble"]["agreement"] < 0.5, r["court"]["ensemble"]
    assert r["confidence"] <= 0.6 and r["court"]["verdict"] == "tentative", (r["confidence"], r["court"]["verdict"])
    assert any("samples disagreed" in m for m in r["missing_evidence"]), r["missing_evidence"]
    print("agreement test passed")

if __name__ == "__main__":
    test_agreement_lowers_confidence()
