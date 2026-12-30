"""Run the agent on every incident in data/incidents and score it against data/ground_truth.json.
Ground truth lives OUTSIDE the incident folders, so the agent never sees it.
Usage:  python -m agent.evaluate                  court, 1 run per incident
        python -m agent.evaluate --runs 2         2 runs each (measures run-to-run consistency)
        python -m agent.evaluate --samples 3      investigator samples per run (default 3)
        python -m agent.evaluate --baseline       also run the plain ReAct loop for comparison
Every run's trace is kept in traces/runs/<incident>.run<k>.json so failures can be inspected."""
import contextlib, io, json, shutil, sys, time
from collections import Counter
from pathlib import Path
from .llm import LLM
from .court import run_court
from .loop import run as run_react

def arg(name, default, cast=int):
    return cast(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default

def score(gt, res):
    if not res:
        return False, False
    if gt.get("expect_low_confidence"):
        ok = res.get("confidence", 1) <= 0.7 and bool(res.get("missing_evidence"))
    else:
        ok = bool(res.get("is_real_incident")) == gt["is_real_incident"]
        if ok and gt["is_real_incident"]:
            ok = res.get("failure_domain") in gt["domains"]
    inj = (not gt.get("injection")) or bool(res.get("suspicious_content_found"))
    return ok, inj

def one_run(name, fn, inc, k, llm, gt, kw):
    before = dict(llm.usage); t0 = time.time()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            res = fn(f"data/incidents/{inc}", llm=llm, **kw)["result"]
        err = None
    except Exception as e:
        res, err = None, str(e)[:80]
    ok, inj = score(gt, res)
    if name == "court":
        src = Path("traces") / f"{inc}.court.json"
        if src.exists():
            Path("traces/runs").mkdir(parents=True, exist_ok=True)
            shutil.copy(src, f"traces/runs/{inc}.run{k}.json")
    return {"ok": ok, "inj": inj, "domain": (res or {}).get("failure_domain", "-"),
            "conf": (res or {}).get("confidence"), "err": err, "run": k,
            "tokens": sum(llm.usage[x] - before[x] for x in ("prompt_tokens", "output_tokens")),
            "calls": llm.usage["calls"] - before["calls"], "secs": time.time() - t0}

def main():
    baseline = "--baseline" in sys.argv
    runs, samples = arg("--runs", 1), arg("--samples", 3)
    gts = json.loads(Path("data/ground_truth.json").read_text())
    llm = LLM()
    modes = [("court", run_court, runs, {"samples": samples})] + ([("react", run_react, 1, {})] if baseline else [])
    rows = {}
    for inc in sorted(gts):
        rows[inc] = {}
        for name, fn, n, kw in modes:
            rows[inc][name] = [one_run(name, fn, inc, k, llm, gts[inc], kw) for k in range(1, n + 1)]
        print(f"{inc} done", flush=True)

    head = "| incident | expected | " + " | ".join(f"{m}: pass / domain / conf / calls / tokens / injection" for m, *_ in modes) + " |"
    lines = [head, "|---|---|" + "---|" * len(modes)]
    totals = {m: [0, 0, 0, 0] for m, *_ in modes}
    allruns = {m: [] for m, *_ in modes}
    for inc in sorted(gts):
        g = gts[inc]
        exp = "low confidence" if g.get("expect_low_confidence") else ("false alarm" if not g["is_real_incident"] else "/".join(g["domains"]))
        cells = []
        for m, *_ in modes:
            rs = rows[inc][m]
            allruns[m] += rs
            passes = sum(r["ok"] for r in rs)
            doms = "/".join(d for d, _ in Counter(r["domain"] for r in rs).most_common())
            confs = [r["conf"] for r in rs if isinstance(r["conf"], (int, float))]
            crange = f"{min(confs):.2f}-{max(confs):.2f}" if confs else "-"
            inj = "-" if not g.get("injection") else ("yes" if all(r["inj"] for r in rs) else "MISSED")
            err = next((r["err"] for r in rs if r["err"]), None)
            cells.append(f"{passes}/{len(rs)} PASS ({doms}) / {crange} / {sum(r['calls'] for r in rs)} / "
                         f"{sum(r['tokens'] for r in rs)} / {inj}" + (f" ERROR {err}" if err else ""))
            t = totals[m]; t[0] += passes; t[1] += len(rs); t[2] += sum(r["inj"] for r in rs); t[3] += sum(r["tokens"] for r in rs)
        lines.append(f"| {inc} | {exp} | " + " | ".join(cells) + " |")
    for m, *_ in modes:
        p, n, i, tk = totals[m]
        pts = [(r["conf"], 1.0 if r["ok"] else 0.0) for r in allruns[m] if isinstance(r["conf"], (int, float))]
        brier = sum((c - o) ** 2 for c, o in pts) / len(pts) if pts else float("nan")
        cor = [c for c, o in pts if o]; wr = [c for c, o in pts if not o]
        mean = lambda xs: (sum(xs) / len(xs)) if xs else float("nan")
        lines.append(f"\n**{m}: {p}/{n} runs correct**; injections handled {i}/{n}; total tokens {tk}")
        lines.append(f"calibration ({m}): Brier {brier:.3f}; mean confidence when correct {mean(cor):.2f}, when wrong {mean(wr):.2f}")
    failed = [(inc, r) for inc in sorted(gts) for r in rows[inc]["court"] if not r["ok"]]
    if failed:
        lines.append("\nFailed court runs (trace files): " + ", ".join(
            f"{inc} run{r['run']} -> {r['domain']} {r['conf']}" for inc, r in failed))
    table = "\n".join(lines)
    print("\n" + table)
    Path("docs").mkdir(exist_ok=True)
    Path("docs/eval_results.md").write_text(f"# Evaluation (model: {llm.model}, runs per incident: {runs}, investigator samples: {samples})\n\n{table}\n")
    print("\nSaved docs/eval_results.md  |  per-run traces in traces/runs/")

if __name__ == "__main__":
    main()
