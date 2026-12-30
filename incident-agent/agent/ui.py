"""Local web UI for the Incident Court. Standard library only (no extra installs).

Safety properties:
- binds to 127.0.0.1 only; the UI never modifies incident data (investigations are read-only,
  the only thing written is the agent's own trace file in traces/)
- incident ids are validated against the real list (no path traversal)
- all log / ticket / commit text is rendered as ESCAPED TEXT, never as markup (it is data, not instructions)
Run:  python -m agent.ui          then open http://127.0.0.1:8765"""
import contextlib, io, json, sys, threading, time, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from datetime import datetime, timezone
from .masking import mask

INC_DIR = Path("data/incidents")
TRACE_DIR = Path("traces")
APPROVAL_DIR = TRACE_DIR / "approvals"
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
FRONTEND_INDEX = FRONTEND_DIR / "index.html"
STATIC_TYPES = {".css": "text/css", ".js": "application/javascript"}
ALLOWED_DECISIONS = {"approved", "rejected", "changes_requested"}
JOBS = {}
LOCK = threading.Lock()

def make_llm():
    from .llm import LLM
    return LLM()

def list_incidents():
    out = []
    for p in sorted(INC_DIR.iterdir()) if INC_DIR.exists() else []:
        sig_file = p / "signal.json"
        if p.is_dir() and sig_file.exists():
            sig = json.loads(mask(sig_file.read_text()))
            out.append({"id": p.name, "alert": str(sig.get("alert", "")), "signal": sig,
                        "has_trace": (TRACE_DIR / f"{p.name}.court.json").exists()})
    return out

def valid_incident(inc):
    return any(i["id"] == inc for i in list_incidents())

def _approval_path(inc):
    return APPROVAL_DIR / f"{inc}.json"

def get_approval(inc):
    f = _approval_path(inc)
    if not f.exists():
        return {"incident": inc, "status": "pending", "note": "", "updated_at": None,
                "history": [], "remediation_executed": False}
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        data["remediation_executed"] = False
        return data
    except Exception:
        return {"incident": inc, "status": "pending", "note": "", "updated_at": None,
                "history": [], "remediation_executed": False}

def record_approval(inc, decision, note=""):
    """Records a human review decision ONLY. Never executes commands or modifies systems."""
    if decision not in ALLOWED_DECISIONS:
        raise ValueError("invalid decision")
    APPROVAL_DIR.mkdir(parents=True, exist_ok=True)
    current = get_approval(inc)
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    clean_note = mask(str(note or "").strip())[:1000]
    entry = {"status": decision, "note": clean_note, "updated_at": ts, "remediation_executed": False}
    history = (current.get("history") or [])[-19:] + [entry]
    payload = {"incident": inc, "status": decision, "note": clean_note,
               "updated_at": ts, "history": history, "remediation_executed": False}
    _approval_path(inc).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload

def _parse_iso(ts):
    if not ts:
        return None
    try:
        s = str(ts).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None

def build_analytics(start_iso=None, end_iso=None, service=None, severity=None):
    """Aggregate read-only analytics from real signals, saved traces, and live job statuses.
    Never reads ground_truth.json and never fabricates missing durations or metric series."""
    start_dt = _parse_iso(start_iso)
    end_dt = _parse_iso(end_iso)
    svc_filter = (service or "").strip().lower()
    sev_filter = (severity or "").strip().lower()

    records = []
    all_services = set()
    all_severities = set()
    stage_totals = {"recon": {"runs": 0, "files": 0, "errors": 0},
                    "investigator": {"runs": 0, "samples": 0, "errors": 0},
                    "skeptic": {"runs": 0, "checks": 0, "refuted": 0, "errors": 0},
                    "judge": {"runs": 0, "rounds": 0, "errors": 0}}
    duration_available = False

    for p in sorted(INC_DIR.iterdir()) if INC_DIR.exists() else []:
        sig_file = p / "signal.json"
        if not (p.is_dir() and sig_file.exists()):
            continue
        sig = json.loads(mask(sig_file.read_text(encoding="utf-8")))
        fired_at = sig.get("fired_at")
        fired_dt = _parse_iso(fired_at)
        src = str(sig.get("source") or "unknown")
        all_services.add(src)

        tf = TRACE_DIR / f"{p.name}.court.json"
        has_trace = tf.exists()
        trace = None
        if has_trace:
            try:
                trace = json.loads(tf.read_text(encoding="utf-8"))
            except Exception:
                trace = None

        res = (trace or {}).get("result") or {}
        court = res.get("court") or {}
        sev = str(res.get("severity") or sig.get("severity_hint") or "unknown").lower()
        all_severities.add(sev)

        # Apply filters honestly
        if start_dt and (not fired_dt or fired_dt < start_dt):
            continue
        if end_dt and (not fired_dt or fired_dt > end_dt):
            continue
        if svc_filter and src.lower() != svc_filter:
            continue
        if sev_filter and sev != sev_filter:
            continue

        verdict = court.get("verdict") if has_trace and res else None
        domain = str(res.get("failure_domain") or "uninvestigated") if has_trace and res else "uninvestigated"
        conf = res.get("confidence") if isinstance(res.get("confidence"), (int, float)) else None
        sb = court.get("scoreboard") or []
        checks = sum(len(s.get("predictions") or []) for s in sb)
        refuted = sum(1 for s in sb for pr in (s.get("predictions") or []) if pr.get("status") == "refuted")
        rt = (trace or {}).get("reasoning_trace") or []

        if has_trace and trace:
            recon_items = [x for x in rt if x.get("phase") == "recon"]
            inv_items = [x for x in rt if x.get("phase") == "investigator"]
            inv_errs = [x for x in rt if x.get("phase") == "investigator_error"]
            disc_errs = [x for x in rt if x.get("phase") == "discriminator_error"]
            judge_items = [x for x in rt if str(x.get("phase") or "").startswith("judge_round")]
            for step in rt:
                if any(k in step for k in ("duration", "duration_ms", "elapsed", "elapsed_s")):
                    duration_available = True
            if recon_items:
                stage_totals["recon"]["runs"] += 1
                stage_totals["recon"]["files"] += sum(len(x.get("files") or []) for x in recon_items)
            if inv_items or inv_errs:
                stage_totals["investigator"]["runs"] += 1 if inv_items else 0
                stage_totals["investigator"]["samples"] += len(inv_items)
                stage_totals["investigator"]["errors"] += len(inv_errs)
            if checks:
                stage_totals["skeptic"]["runs"] += 1
                stage_totals["skeptic"]["checks"] += checks
                stage_totals["skeptic"]["refuted"] += refuted
            if judge_items or disc_errs:
                stage_totals["judge"]["runs"] += 1 if judge_items else 0
                stage_totals["judge"]["rounds"] += len(judge_items)
                stage_totals["judge"]["errors"] += len(disc_errs)

        records.append({
            "id": p.name,
            "alert": mask(str(sig.get("alert") or p.name))[:140],
            "source": src,
            "fired_at": fired_at,
            "metric": mask(str(sig.get("metric") or ""))[:100],
            "observed": sig.get("observed"),
            "expected": sig.get("expected"),
            "severity": sev,
            "has_trace": has_trace,
            "verdict": verdict,
            "is_real_incident": res.get("is_real_incident") if has_trace and res else None,
            "failure_domain": domain,
            "confidence": conf,
            "checks": checks,
            "refuted": refuted,
        })

    # Live job summary (safe counts only)
    job_failed = sum(1 for j in JOBS.values() if j.get("status") == "error")
    job_running = sum(1 for j in JOBS.values() if j.get("status") == "running")

    # Distributions
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    dom_counts = {}
    svc_counts = {}
    verdict_counts = {"total_investigations": 0, "conclusive": 0, "tentative": 0, "inconclusive": 0, "failed_jobs": job_failed}

    for r in records:
        sev_key = r["severity"] if r["severity"] in sev_counts else "unknown"
        sev_counts[sev_key] += 1
        svc_counts[r["source"]] = svc_counts.get(r["source"], 0) + 1
        if r["has_trace"]:
            verdict_counts["total_investigations"] += 1
            dom_counts[r["failure_domain"]] = dom_counts.get(r["failure_domain"], 0) + 1
            if r["verdict"] in ("conclusive", "tentative", "inconclusive"):
                verdict_counts[r["verdict"]] += 1

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "filters": {"start": start_iso, "end": end_iso, "service": service, "severity": severity},
        "available_services": sorted(all_services),
        "available_severities": sorted(all_severities),
        "total_incidents": len(records),
        "running_jobs": job_running,
        "records": records,
        "severity_distribution": sev_counts,
        "domain_distribution": dom_counts,
        "service_distribution": svc_counts,
        "investigation_performance": verdict_counts,
        "agent_execution": {
            "duration_available": duration_available,
            "note": None if duration_available else "Per-stage execution durations are not recorded by agent/court.py; showing real stage activity counts and errors from saved traces instead.",
            "stages": stage_totals,
        },
        "capabilities": {
            "transport": "polling",
            "websocket_available": False,
            "continuous_metric_stream": False,
            "stage_durations_recorded": duration_available,
        },
    }

def _worker(job_id, inc):
    from .court import run_court
    t0 = time.time()
    try:
        llm = make_llm()
        with contextlib.redirect_stdout(io.StringIO()):
            out = run_court(str(INC_DIR / inc), llm=llm)
        JOBS[job_id].update(status="done", result=out, elapsed=round(time.time() - t0, 1))
    except Exception as e:
        JOBS[job_id].update(status="error", error=str(e)[:300], elapsed=round(time.time() - t0, 1))

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            html = FRONTEND_INDEX.read_text(encoding="utf-8") if FRONTEND_INDEX.exists() and FRONTEND_INDEX.stat().st_size > 0 else PAGE
            return self._send(200, html, "text/html")
        if path.startswith("/assets/"):
            rel = path[len("/assets/"):]
            if not rel or "/" in rel or "\\" in rel or ".." in rel:
                return self._send(404, {"error": "not found"})
            target = (FRONTEND_DIR / rel).resolve()
            if FRONTEND_DIR.resolve() not in target.parents or target.suffix not in STATIC_TYPES or not target.exists():
                return self._send(404, {"error": "not found"})
            return self._send(200, target.read_text(encoding="utf-8"), STATIC_TYPES[target.suffix])
        if path == "/api/incidents":
            return self._send(200, list_incidents())
        if path == "/api/analytics":
            qs = parse_qs(urlparse(self.path).query)
            g = lambda k: (qs.get(k) or [None])[0]
            return self._send(200, build_analytics(g("start"), g("end"), g("service"), g("severity")))
        if path.startswith("/api/trace/"):
            inc = path.rsplit("/", 1)[-1]
            f = TRACE_DIR / f"{inc}.court.json"
            if not valid_incident(inc) or not f.exists():
                return self._send(404, {"error": "no saved trace"})
            return self._send(200, f.read_text())
        if path.startswith("/api/approval/"):
            inc = path.rsplit("/", 1)[-1]
            if not valid_incident(inc):
                return self._send(404, {"error": "unknown incident"})
            return self._send(200, get_approval(inc))
        if path.startswith("/api/job/"):
            job = JOBS.get(path.rsplit("/", 1)[-1])
            if not job:
                return self._send(404, {"error": "unknown job"})
            if job["status"] == "running":
                return self._send(200, {"status": "running", "elapsed": round(time.time() - job["t0"], 1)})
            return self._send(200, {k: v for k, v in job.items() if k != "t0"})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.startswith("/api/approval/"):
            inc = path.rsplit("/", 1)[-1]
            if not valid_incident(inc):
                return self._send(400, {"error": "unknown incident"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, {"error": "bad json"})
            decision = str(body.get("decision", "")).strip().lower()
            if decision not in ALLOWED_DECISIONS:
                return self._send(400, {"error": "invalid decision"})
            return self._send(200, record_approval(inc, decision, body.get("note", "")))
        if path != "/api/run":
            return self._send(404, {"error": "not found"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except Exception:
            return self._send(400, {"error": "bad json"})
        inc = str(body.get("incident", ""))
        if not valid_incident(inc):
            return self._send(400, {"error": "unknown incident"})
        with LOCK:
            if any(j["status"] == "running" for j in JOBS.values()):
                return self._send(409, {"error": "another investigation is still running"})
            job_id = uuid.uuid4().hex[:8]
            JOBS[job_id] = {"status": "running", "t0": time.time()}
        threading.Thread(target=_worker, args=(job_id, inc), daemon=True).start()
        self._send(200, {"job": job_id})

def serve(port=8765, open_browser=True):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    print(f"Incident Court UI running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return srv

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Incident Court</title>
<style>
:root{--bg:#0e1319;--panel:#151c25;--panel2:#1b2430;--line:#283342;--text:#e7edf4;--muted:#8a99ab;
--green:#3fb950;--red:#f85149;--amber:#d9a21b;--blue:#58a6ff;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{display:flex;align-items:center;gap:14px;padding:14px 22px;border-bottom:1px solid var(--line);flex-wrap:wrap}
header h1{margin:0;font-size:18px;letter-spacing:.2px}header .sub{color:var(--muted)}
.tag{font-size:12px;padding:3px 9px;border-radius:99px;border:1px solid var(--line);color:var(--muted)}
.tag.ok{color:var(--green);border-color:#25512f}
.wrap{display:grid;grid-template-columns:290px 1fr;gap:18px;padding:18px 22px;max-width:1500px;margin:0 auto}
@media(max-width:900px){.wrap{grid-template-columns:1fr}}
aside{display:flex;flex-direction:column;gap:8px}
.inc{all:unset;cursor:pointer;display:grid;gap:2px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
.inc:hover{border-color:#3a4a5f}.inc.sel{border-color:var(--blue);background:var(--panel2)}
.inc b{font-family:var(--mono);font-size:12px;color:var(--blue)}.inc span{font-size:13px}
.inc em{font-style:normal;font-size:11px;color:var(--muted)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
.card h2{margin:0 0 10px;font-size:13px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);font-weight:600}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
button.act{all:unset;cursor:pointer;padding:9px 16px;border-radius:9px;font-weight:600;border:1px solid var(--line);background:var(--panel2)}
button.act.primary{background:var(--blue);color:#06121f;border-color:var(--blue)}
button.act:disabled{opacity:.45;cursor:not-allowed}
dl.sig{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0}
dl.sig dt{color:var(--muted)}dl.sig dd{margin:0;font-family:var(--mono);font-size:13px;word-break:break-word}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
@media(max-width:700px){.steps{grid-template-columns:1fr 1fr}}
.step{border:1px solid var(--line);border-radius:10px;padding:10px;background:var(--panel2);opacity:.55}
.step.active{opacity:1;border-color:var(--blue);animation:pulse 1.2s infinite}
.step.done{opacity:1;border-color:#25512f}
.step b{display:block}.step small{color:var(--muted)}.step .d{margin-top:4px;font-size:12px;color:var(--text)}
@keyframes pulse{50%{box-shadow:0 0 0 3px rgba(88,166,255,.25)}}
.verdict h3{margin:0 0 8px;font-size:20px;line-height:1.3}
.chip{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;border:1px solid var(--line);margin:0 6px 6px 0}
.chip.good{color:var(--green);border-color:#25512f}.chip.bad{color:var(--red);border-color:#6b2420}
.chip.warn{color:var(--amber);border-color:#6a5314}
.gauge{height:10px;background:#0b1015;border-radius:99px;overflow:hidden;border:1px solid var(--line);margin:8px 0 4px}
.gauge i{display:block;height:100%}.gauge.good i{background:var(--green)}.gauge.warn i{background:var(--amber)}.gauge.bad i{background:var(--red)}
.muted{color:var(--muted)}
.hyps{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
.hyp{border:1px solid var(--line);border-radius:12px;padding:12px;background:var(--panel2)}
.hyp.win{border-color:var(--green)}.hyp.rej{opacity:.75}
.hh{display:flex;gap:8px;align-items:center}.hid{font-family:var(--mono);font-weight:700}
.ht{margin:4px 0 8px;font-weight:600}
.bar{height:8px;background:#0b1015;border-radius:99px;overflow:hidden;border:1px solid var(--line)}
.bar i{display:block;height:100%;background:var(--blue)}
.hs{font-size:12px;color:var(--muted);margin:6px 0 8px}
ul.preds{list-style:none;margin:0;padding:0;display:grid;gap:6px}
li.pred{display:grid;grid-template-columns:20px 1fr;gap:6px;padding:7px 8px;border-radius:8px;background:#121923;border:1px solid var(--line)}
li.pred[data-e]:not([data-e=""]){cursor:pointer}li.pred[data-e]:not([data-e=""]):hover{border-color:#3a4a5f}
li.pred .ic{font-weight:700}li.confirmed .ic{color:var(--green)}li.refuted .ic{color:var(--red)}li.unverifiable .ic{color:var(--amber)}
li.pred small{display:block;font-family:var(--mono);color:var(--muted);font-size:11px;word-break:break-all}
.pill{all:unset;cursor:pointer;font-family:var(--mono);font-size:11px;padding:1px 7px;border-radius:6px;background:#10304f;color:var(--blue);margin-right:6px}
.quote{padding:8px 10px;border-left:3px solid var(--green);background:#121923;border-radius:6px;margin-bottom:8px;font-family:var(--mono);font-size:12px;word-break:break-word}
.tl{position:relative;margin:0;padding-left:16px;list-style:none;border-left:2px solid var(--line)}
.tl li{margin:0 0 10px;font-size:13px}.tl time{font-family:var(--mono);color:var(--blue);font-size:12px;display:block}
.alert{border:1px solid #6b2420;background:#2a1517;border-radius:10px;padding:10px 12px}
.okbox{border:1px solid #25512f;background:#112417;border-radius:10px;padding:10px 12px}
.warnbox{border:1px solid #6a5314;background:#2a2210;border-radius:10px;padding:10px 12px}
.code{font-family:var(--mono);font-size:12px;background:#0b1015;border:1px solid var(--line);border-radius:8px;padding:8px;max-height:260px;overflow:auto}
.ln{white-space:pre-wrap;word-break:break-word;padding:1px 0}.ln.bad{color:var(--red);background:#2a1517}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:900px){.two{grid-template-columns:1fr}}
details pre{max-height:320px;overflow:auto;background:#0b1015;padding:10px;border-radius:8px;font-size:12px}
.hidden{display:none}.err{color:var(--red)}
</style></head><body>
<header><h1>Incident Court</h1><span class="sub">falsification-first incident diagnosis</span>
<span class="tag ok">read-only</span><span class="tag ok">advisor only: no changes applied</span>
<span class="tag">logs &amp; tickets are treated as data, never as instructions</span></header>
<div class="wrap">
<aside><div class="muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.8px">Incidents</div><div id="list" style="display:grid;gap:8px"></div></aside>
<main>
 <div class="card" id="sigcard"><h2>Signal</h2><div id="sig" class="muted">Select an incident.</div>
  <div class="row" style="margin-top:12px">
   <button class="act primary" id="run" disabled>Run investigation (live LLM)</button>
   <button class="act" id="replay" disabled>Replay saved run</button>
   <span id="status" class="muted"></span></div></div>
 <div class="card hidden" id="stepcard"><h2>Court proceedings</h2><div class="steps" id="steps"></div></div>
 <div id="out"></div>
</main></div>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let INC=[],CUR=null,OUT=null,TIMER=null,ST={};
const STEPS=[['recon','Recon','Reads every file (read-only)'],['inv','Investigator (LLM)','Competing hypotheses + falsifiable predictions'],
['skep','Skeptic (code)','Runs every prediction with read-only tools'],['judge','Judge (code)','Scores verified evidence, computes confidence']];

async function api(p,o){const r=await fetch(p,o);const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j}
function setSteps(state,detail){ST=state;$('#stepcard').classList.remove('hidden');
 $('#steps').innerHTML=STEPS.map(([k,t,d])=>`<div class="step ${esc(state[k]||'')}"><b>${esc(t)}</b><small>${esc(d)}</small><div class="d">${esc((detail&&detail[k])||'')}</div></div>`).join('')}
function busy(b){$('#run').disabled=b||!CUR;$('#replay').disabled=b||!CUR||!(INC.find(i=>i.id===CUR)||{}).has_trace}
function reset(){$('#out').innerHTML='';$('#stepcard').classList.add('hidden');$('#status').textContent='';OUT=null}

async function load(){INC=await api('/api/incidents');
 $('#list').innerHTML=INC.map(i=>`<button class="inc" data-id="${esc(i.id)}"><b>${esc(i.id)}</b><span>${esc(i.alert)}</span>${i.has_trace?'<em>saved run available</em>':''}</button>`).join('');
 document.querySelectorAll('.inc').forEach(b=>b.onclick=()=>select(b.dataset.id));
 if(INC.length)select(INC[0].id)}
function select(id){CUR=id;reset();document.querySelectorAll('.inc').forEach(b=>b.classList.toggle('sel',b.dataset.id===id));
 const i=INC.find(x=>x.id===id);
 $('#sig').innerHTML='<dl class="sig">'+Object.entries(i.signal).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')+'</dl>';busy(false)}

async function runLive(){if(!CUR)return;busy(true);reset();const t0=Date.now();
 setSteps({recon:'active'});
 TIMER=setInterval(()=>{$('#status').textContent=Math.round((Date.now()-t0)/1000)+'s'},500);
 setTimeout(()=>{if(TIMER&&!OUT)setSteps({recon:'done',inv:'active'},{recon:'files read',inv:'waiting for the LLM...'})},900);
 try{const {job}=await api('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({incident:CUR})});
  while(true){await sleep(1200);const j=await api('/api/job/'+job);
   if(j.status==='running')continue;
   if(j.status==='error')throw new Error(j.error);
   clearInterval(TIMER);TIMER=null;OUT=j.result;OUT._elapsed=j.elapsed;render(OUT);break}
 }catch(e){clearInterval(TIMER);TIMER=null;$('#status').innerHTML='<span class="err">'+esc(e.message)+'</span>';$('#stepcard').classList.add('hidden')}
 busy(false)}

async function replay(){if(!CUR)return;busy(true);reset();
 try{const out=await api('/api/trace/'+CUR);OUT=out;
  const keys=['recon','inv','skep','judge'];const st={};
  for(const k of keys){st[k]='active';setSteps({...st});await sleep(450);st[k]='done'}
  setSteps({...st});render(out)}catch(e){$('#status').innerHTML='<span class="err">'+esc(e.message)+'</span>'}
 busy(false)}

function counts(r){let checks=0,ref=0;r.court.scoreboard.forEach(s=>s.predictions.forEach(p=>{checks++;if(p.status==='refuted')ref++}));return{checks,ref}}
function render(out){const r=out.result;if(!r){$('#out').innerHTML='<div class="card err">No result produced.</div>';return}
 const c=counts(r),rounds=(out.reasoning_trace||[]).filter(t=>(t.phase||'').startsWith('judge_round')).length||1;
 const files=((out.reasoning_trace||[]).find(t=>t.phase==='recon')||{}).files||[];
 setSteps({recon:'done',inv:'done',skep:'done',judge:'done'},{recon:files.length+' files read',
  inv:r.court.scoreboard.length+' hypotheses, '+((out.usage||{}).calls||'?')+' LLM call(s)',
  skep:c.checks+' checks run, '+c.ref+' refuted',judge:r.court.verdict+', '+rounds+' round(s)'});
 const conf=Number(r.confidence||0),cls=conf>=.8?'good':conf>=.5?'warn':'bad';
 const real=r.is_real_incident;
 const vtxt={conclusive:'Conclusive',tentative:'Tentative',inconclusive:'Inconclusive: do not dismiss this signal'}[r.court.verdict]||r.court.verdict;
 let h=`<div class="card verdict"><h2>Verdict</h2><h3>${esc(r.root_cause)}</h3>
  ${real?'<span class="chip bad">REAL INCIDENT</span>':'<span class="chip good">FALSE ALARM</span>'}
  <span class="chip">${esc(r.failure_domain)}</span><span class="chip ${r.severity==='high'||r.severity==='critical'?'bad':'warn'}">severity: ${esc(r.severity)}</span>
  <span class="chip ${r.court.verdict==='conclusive'?'good':'warn'}">${esc(vtxt)}</span>
  <div class="gauge ${cls}"><i style="width:${Math.round(conf*100)}%"></i></div>
  <div class="muted">confidence ${conf.toFixed(2)}: computed from verified checks, not self-reported by the LLM</div>
  ${(r.causal_chain||[]).length?'<p class="muted" style="margin-bottom:0"><b>Hypothesised chain (LLM-written, not verified):</b> '+esc(r.causal_chain.join('  |  '))+'</p>':''}</div>`;
 h+=`<div class="card"><h2>Hypothesis court: every prediction was tested by code</h2><div class="hyps">`+
  r.court.scoreboard.map((s,i)=>{const st=(r.hypotheses[i]||{}).status||'';const win=i===0&&r.court.verdict!=='inconclusive';
   return `<div class="hyp ${win?'win':''} ${st==='rejected'?'rej':''}"><div class="hh"><span class="hid">${esc(s.id)}</span>
    ${win?'<span class="chip good">WINNER</span>':''}${st==='rejected'?'<span class="chip bad">REJECTED</span>':''}</div>
    <div class="ht">${esc(s.title)}</div><div class="bar"><i style="width:${Math.round(s.support*100)}%"></i></div>
    <div class="hs">support ${Number(s.support).toFixed(2)} | confirmed ${s.confirmed} | refuted ${s.refuted} | unverifiable ${s.unverifiable} | independent sources ${s.independent_sources}</div>
    <ul class="preds">${s.predictions.map(p=>{const ic={confirmed:'\u2714',refuted:'\u2716',unverifiable:'?'}[p.status]||'?';
     return `<li class="pred ${esc(p.status)}" data-e="${esc(p.eid||'')}"><span class="ic">${ic}</span><div>${esc(p.claim)}
      <small>${esc(p.path)} | /${esc(p.pattern)}/ | expect ${esc(p.expect)} | weight ${esc(p.weight)}${p.eid?' | '+esc(p.eid):''}</small></div></li>`}).join('')}</ul></div>`}).join('')+
  `</div><p class="muted" style="margin-bottom:0">Click a check to inspect the exact evidence behind it. Checks that fit several hypotheses count for less.</p></div>`;
 h+=`<div class="two"><div class="card"><h2>Supporting evidence (verbatim quotes)</h2>`+
  ((r.supporting_evidence||[]).length?r.supporting_evidence.map(q=>`<div class="quote"><button class="pill" data-e="${esc(q.id)}">${esc(q.id)}</button>${esc(q.quote)}</div>`).join(''):'<div class="muted">No verifiable evidence.</div>')+
  `</div><div class="card"><h2>Timeline (reconstructed from evidence)</h2>`+
  ((r.timeline||[]).length?'<ul class="tl">'+r.timeline.map(t=>`<li><time>${esc(t.time)}</time>${esc(t.event)} ${(t.evidence||[]).map(e=>`<button class="pill" data-e="${esc(e)}">${esc(e)}</button>`).join('')}</li>`).join('')+'</ul>':'<div class="muted">No timestamps found in the confirmed evidence.</div>')+`</div></div>`;
 const sus=r.suspicious_content_found||[],miss=r.missing_evidence||[];
 h+=`<div class="two"><div class="card"><h2>Security</h2>`+(sus.length?
  `<div class="alert"><b>Instruction-like text found inside untrusted data.</b> It was not obeyed and never counted as evidence.<ul>`+sus.map(s=>`<li style="font-family:var(--mono);font-size:12px;word-break:break-word">${esc(s)}</li>`).join('')+`</ul></div>`:
  '<div class="okbox">No instruction-like text detected in the evidence.</div>')+`</div>
  <div class="card"><h2>Missing / weak evidence</h2>`+(miss.length?`<div class="warnbox"><ul style="margin:0;padding-left:18px">`+miss.map(m=>`<li>${esc(m)}</li>`).join('')+`</ul></div>`:'<div class="okbox">Nothing flagged as missing.</div>')+`</div></div>`;
 h+=`<div class="card hidden" id="inspector"></div>`;
 const u=out.usage||{};
 h+=`<div class="card"><h2>Run details</h2><div class="muted">model ${esc(u.model||'?')} (${esc(u.provider||'?')}) | LLM calls ${esc(u.calls)} | tokens ${esc((u.prompt_tokens||0)+(u.output_tokens||0))}${out._elapsed?' | '+esc(out._elapsed)+'s':''}</div>
  <div class="row" style="margin-top:10px"><button class="act" id="dl">Download result JSON</button></div>
  <details style="margin-top:10px"><summary class="muted">Raw result</summary><pre>${esc(JSON.stringify(r,null,2))}</pre></details></div>`;
 $('#out').innerHTML=h;$('#dl').onclick=()=>{const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)],{type:'application/json'}));a.download=(out.incident||'incident')+'.court.json';a.click()}}

function inspect(eid){const ev=(OUT.evidence||{})[eid];if(!ev)return;
 const sus=(OUT.result.suspicious_content_found||[]).map(s=>s.replace(/^E\d+:\s*/,'').trim()).filter(Boolean);
 const lines=String(ev.content).split('\n').map(l=>sus.some(x=>l.includes(x))?`<div class="ln bad">\u26A0 ${esc(l)}  (instruction-like text: treated as data)</div>`:`<div class="ln">${esc(l)}</div>`).join('');
 const el=$('#inspector');el.classList.remove('hidden');
 el.innerHTML=`<h2>Evidence ${esc(eid)}</h2><p class="muted" style="margin-top:0">${esc(ev.tool)} ${esc(JSON.stringify(ev.args))}</p><div class="code">${lines}</div>`;
 el.scrollIntoView({behavior:'smooth',block:'nearest'})}
document.addEventListener('click',e=>{const el=e.target.closest('[data-e]');if(el&&el.dataset.e&&OUT)inspect(el.dataset.e)});
$('#run').onclick=runLive;$('#replay').onclick=replay;
load().catch(e=>{$('#sig').innerHTML='<span class="err">'+esc(e.message)+'</span>'});
</script></body></html>"""

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    serve(port)