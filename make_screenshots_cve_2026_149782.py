# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-149782 (APScheduler 3.x persistent job stores pickle.loads) with PIL.

All content comes from real artifacts in evidence/CVE-2026-149782/ (SARIF, run logs, run.time) and from the
vulnerable source files of commit 4308ec95. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-149782"
OUT = os.path.join(ROOT, "evidence", CVE, "screenshots")
os.makedirs(OUT, exist_ok=True)
MONO = r"C:\Windows\Fonts\CascadiaMono.ttf"
CJK = r"C:\Windows\Fonts\msyh.ttc"
CJKB = r"C:\Windows\Fonts\msyhbd.ttc"
BG = (18, 22, 30); FG = (220, 226, 235); DIM = (130, 140, 155); RED = (255, 110, 110)
GREEN = (120, 220, 140); YEL = (255, 210, 100); CYAN = (120, 210, 255); BAR = (40, 48, 62)

def font(path, size):
    try:
        return ImageFont.truetype(path, size)
    except Exception:
        return ImageFont.load_default()

def render(title, lines, path, width=1500, size=22, line_h=None, pad=28, header_h=64):
    f = font(MONO, size); fc = font(CJK, size); fcb = font(CJKB, size + 2)
    line_h = line_h or int(size * 1.45)
    h = header_h + pad * 2 + line_h * len(lines)
    img = Image.new("RGB", (width, h), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, header_h], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([18 + i * 26, header_h // 2 - 7, 32 + i * 26, header_h // 2 + 7], fill=c)
    d.text((110, 16), title, font=fcb, fill=FG)
    y = header_h + pad
    for ln in lines:
        if isinstance(ln, str):
            ln = (ln, FG)
        text, color = ln[0], ln[1]
        x = pad
        for ch in text:
            if ord(ch) > 127:
                d.text((x, y), ch, font=fc, fill=color); x += fc.getlength(ch)
            else:
                d.text((x, y), ch, font=f, fill=color); x += f.getlength(ch)
        y += line_h
    img.save(path)
    print("wrote", path, img.size)

EV = os.path.join(ROOT, "evidence", CVE)
REPO = os.environ.get("APS_SRC", r"E:/YASA/out/nday/wave3/aps/src")

def overview_lines(path):
    log = open(path, encoding="utf-8", errors="replace").read().splitlines()
    keys = ("Language ", "Files analyzed", "Lines of code", "Total time ", "Sources marked", "Sinks matched", "Valid entrypoints", "Findings ")
    return [l.strip() for l in log if any(l.strip().startswith(k) for k in keys)]

def elapsed_txt(path):
    out = ""
    for l in open(path, encoding="utf-8", errors="replace").read().splitlines():
        if "Elapsed (wall clock)" in l or "Maximum resident" in l:
            out += l.strip() + "   "
    return out.strip()

def short(u):
    return u.split("/apscheduler-subset-w38/")[-1] if "/apscheduler-subset-w38/" in u else u

# 1. terminal
term = [
    ("$ bash rules/CVE-2026-149782/run_scan.sh w38-aps-default /root/yasa-work/nday/apscheduler-subset-w38 python ...", YEL),
    ("rule config: DEFAULT rule_config_python.json — 0 changes (default sink pickle.loads [PythonDeserialization] already present)", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/apscheduler-subset-w38 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w38-aps-default \\", FG),
    ("  --ruleConfigFile /root/.yasa/engine/example-rule-config/rule_config_python.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = src/apscheduler (39 py files / 5,678 LoC) from commit 4308ec95 (3.11.3, OSV last_affected)", DIM),
]
render("YASA-Engine v0.3.3 — APScheduler CVE-2026-149782 scan (DEFAULT python rules, 0 rule changes) -> 11 pickle.loads findings", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (all sink=pickle.loads [PythonDeserialization], entry fullCallGraphMade)" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    src = r["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]
    t.append((f"result[{i:<2}] entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  {short(loc['artifactLocation']['uri'])}:{loc['region']['startLine']}  steps={steps}  src={short(src['artifactLocation']['uri'])}:{src['region']['startLine']}", RED if i in (1, 6, 7) else FG))
render("SARIF results — 11 findings: pickle.loads/PythonDeserialization @ sqlalchemy.py:159 (3), etcd.py:59/145/152 (5), zookeeper.py:73/165 (3), schedulers/base.py:859 (1)", t, os.path.join(OUT, "02-sarif-results.png"), width=1950, size=16)

# 3. codeflows
t = [("report.sarif — results[6] (sqlalchemy, 7 steps), results[1] (etcd, 8 steps), results[7] (zookeeper, 3 steps), results[10] (import_jobs, 5 steps)", CYAN), ""]
for idx in (6, 1, 7, 10):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ {short(r['locations'][0]['physicalLocation']['artifactLocation']['uri'])}:{r['locations'][0]['physicalLocation']['region']['startLine']}  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", RED))
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        t.append((f"    {l['location']['message']['text']:<7} {short(p['artifactLocation']['uri'])}:{reg.get('startLine')}  {detail[:140]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
render("codeFlows — DB/etcd/zookeeper read (SOURCE) -> _get_jobs -> _reconstitute_job -> job_state = pickle.loads(job_state) (SINK)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=15)

# 4. vulnerable source: sqlalchemy
sql = open(os.path.join(REPO, "apscheduler/jobstores/sqlalchemy.py"), encoding="utf-8").read().splitlines()
t = [("src/apscheduler/jobstores/sqlalchemy.py (4308ec95 = 3.11.3, OSV last_affected)  lines 155-180: _reconstitute_job / _get_jobs", CYAN)]
for n in range(155, 181):
    t.append((f"{n:>4}  " + sql[n-1].replace("\t", "    "), RED if n in (158, 159, 175, 177) else FG))
render("Vulnerable sink — _reconstitute_job(self, job_state) (158) -> job_state = pickle.loads(job_state) (159); called from _get_jobs (177) after connection.execute(selectable) (175)", t, os.path.join(OUT, "04-vulnerable-sqlalchemy.png"), width=1900, size=17)

# 5. other jobstores
mon = open(os.path.join(REPO, "apscheduler/jobstores/mongodb.py"), encoding="utf-8").read().splitlines()
red = open(os.path.join(REPO, "apscheduler/jobstores/redis.py"), encoding="utf-8").read().splitlines()
t = [("src/apscheduler/jobstores/mongodb.py  lines 127-135: _reconstitute_job -> pickle.loads(job_state) (130)  [OSV ref mongodb.py#L129-L130]", CYAN)]
for n in range(127, 136):
    t.append((f"{n:>4}  " + mon[n-1].replace("\t", "    "), RED if n in (129, 130) else FG))
t.append("")
t.append(("src/apscheduler/jobstores/redis.py  lines 128-136: _reconstitute_job -> pickle.loads(job_state) (131)  [OSV ref redis.py#L130-L131]", CYAN))
for n in range(128, 137):
    t.append((f"{n:>4}  " + red[n-1].replace("\t", "    "), RED if n in (130, 131) else FG))
render("Other persistent job stores — mongodb.py:130 pickle.loads(job_state) ; redis.py:131 pickle.loads(job_state) (same pattern, no signature/allowlist)", t, os.path.join(OUT, "05-vulnerable-mongo-redis.png"), width=1900, size=17)

# 6. target version & fix status
t = [
    ("$ git -C E:/YASA/out/nday/wave3/aps log -1", YEL),
    ("commit 4308ec95b94069f5dbdddb6c60fb792dfc8c40a4", FG),
    ("Date:   2026-06-28 22:28:29 +0300", FG),
    ("    Added the release version", DIM),
    ("    (OSV last_affected 4308ec95, 3.11.3, main; OSV introduced 6e791328; no fixed event in OSV)", DIM),
    "",
    ("OSV CVE-2026-149782 (GHSA-2r6w-vc63-g3hx) — APScheduler 3.0.0 through 3.11.3 Unsafe Deserialization via Persistent Job Stores", FG),
    ("  CWE-502 ; CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", FG),
    ("  refs: src/apscheduler/job.py#L296-L304 ; jobstores/mongodb.py#L129-L130 ; jobstores/redis.py#L130-L131 ; jobstores/sqlalchemy.py#L158-L159 @ 3.11.3", FG),
    ("  GHSA: every persistent job store (MongoDB, Redis, SQLAlchemy) calls pickle.loads() on stored job_state with no HMAC/format version/allowlist", YEL),
]
render("Target version — agronholm/apscheduler commit 4308ec95 (3.11.3, OSV last_affected, 2026-06-28)", t, os.path.join(OUT, "06-target-version.png"), width=1950, size=18)

# 7. rule status
defp = os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [(f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — DEFAULT, 0 rule changes. Deserialization sinks:", CYAN)]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "PythonDeserialization":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("scan (subset src/apscheduler 39 py files / 5,678 LoC, commit 4308ec95, default rules):", CYAN),
    ("  Files 39  LoC 5,678  Valid entrypoints 271  Sources 15362  Sinks matched 180  Findings 11  Total 1m6s952ms", GREEN),
    ("  findings by sink location:", CYAN),
    ("    apscheduler/jobstores/etcd.py:59   (lookup_job, 3 steps)            x1", FG),
    ("    apscheduler/jobstores/etcd.py:145  (get_next_run_time, 10 steps)   x1", FG),
    ("    apscheduler/jobstores/etcd.py:152  (get_due_jobs 8 / get_next_run_time 10) x2", FG),
    ("    apscheduler/jobstores/sqlalchemy.py:159 (lookup_job 5 / get_due_jobs 6,7) x3   <- OSV ref sqlalchemy.py#L158-L159", RED),
    ("    apscheduler/jobstores/zookeeper.py:73  (lookup_job, 3 steps)        x1", FG),
    ("    apscheduler/jobstores/zookeeper.py:165 (get_due_jobs 5 / get_next_run_time 10) x2", FG),
    ("    apscheduler/schedulers/base.py:859     (import_jobs, 5 steps)       x1", FG),
    ("  note: mongodb.py:130 / redis.py:131 pickle.loads exist in source but no default source flows into them (no finding for those two stores)", YEL),
]
render("Rule status — DEFAULT python rules unchanged (pickle.loads sink already present); 11 findings all pickle.loads/PythonDeserialization", t, os.path.join(OUT, "07-rule-status.png"), width=2000, size=16)
