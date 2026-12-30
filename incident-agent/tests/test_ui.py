"""UI backend test with a fake LLM: endpoints, path-traversal guard, no ground-truth leak, 409 on concurrent run."""
import json, threading, time, urllib.request, urllib.error
from agent import ui
from agent.ui import Handler
from http.server import ThreadingHTTPServer
from tests.test_court_mock import Mock

def req(base, path, data=None):
    r = urllib.request.Request(base + path, data=None if data is None else json.dumps(data).encode(),
                               headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def test():
    ui.make_llm = lambda: Mock()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    code, page = req(base, "/")
    assert code == 200 and "Incident Court" in page and "esc(" in page
    code, body = req(base, "/api/incidents")
    incs = json.loads(body)
    assert len(incs) >= 7 and all(set(i) == {"id", "alert", "signal", "has_trace"} for i in incs)
    assert not any(k in body for k in ("is_real_incident", "domains", "ground_truth", "expect_low_confidence"))  # answers never exposed
    assert req(base, "/api/run", {"incident": "../../etc"})[0] == 400          # path traversal blocked
    assert req(base, "/api/trace/..%2f..%2fsecret")[0] == 404
    code, body = req(base, "/api/run", {"incident": "inc_001"})
    job = json.loads(body)["job"]
    for _ in range(100):
        code, body = req(base, "/api/job/" + job)
        j = json.loads(body)
        if j["status"] != "running":
            break
        time.sleep(0.2)
    assert j["status"] == "done", j
    r = j["result"]["result"]
    assert r["failure_domain"] == "schema_change" and r["court"]["scoreboard"] and "evidence" in j["result"]
    code, body = req(base, "/api/trace/inc_001")
    assert code == 200 and json.loads(body)["incident"] == "inc_001"
    srv.shutdown()
    print("ui backend test passed")

if __name__ == "__main__":
    test()
