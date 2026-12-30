"""Offline tests (no LLM needed): masking + read-only sandbox."""
from agent.masking import mask
from agent.tools import Toolbox

def test():
    assert "AIza" not in mask("key AIzaSyA1234567890abcdefghijklmnopqrstuvw")
    assert "x@y.com" not in mask("mail x@y.com")
    tb = Toolbox("data/incidents/inc_001")
    assert "E1" in tb.call("list_files", {})
    assert "KeyError" in tb.call("read_file", {"path": "logs/pipeline.log", "grep": "KeyError"})
    assert "ERROR" in tb.call("read_file", {"path": "../../past_incidents.json"})  # path escape blocked
    assert "AIza" not in tb.evidence["E3"]["content"] if "E3" in tb.evidence else True
    print("offline tests passed")

if __name__ == "__main__":
    test()
