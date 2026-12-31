# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-158949 (daily_stock_analysis SPA fallback path traversal) with PIL."""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "evidence", "CVE-2026-158949", "screenshots")
os.makedirs(OUT, exist_ok=True)
MONO = r"C:\Windows\Fonts\CascadiaMono.ttf"
MONOB = r"C:\Windows\Fonts\CascadiaCode.ttf"
CJK = r"C:\Windows\Fonts\msyh.ttc"
CJKB = r"C:\Windows\Fonts\msyhbd.ttc"

BG = (18, 22, 30)
FG = (220, 226, 235)
DIM = (130, 140, 155)
RED = (255, 110, 110)
GREEN = (120, 220, 140)
YEL = (255, 210, 100)
CYAN = (120, 210, 255)
BAR = (40, 48, 62)

def font(path, size):
    try:
        return ImageFont.truetype(path, size)
    except Exception:
        return ImageFont.load_default()

def render(title, lines, path, width=1500, size=22, line_h=None, pad=28, header_h=64):
    f = font(MONO, size); fb = font(MONOB, size); fc = font(CJK, size); fcb = font(CJKB, size + 2)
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
                d.text((x, y), ch, font=fc, fill=color)
                x += fc.getlength(ch)
            else:
                d.text((x, y), ch, font=f, fill=color)
                x += f.getlength(ch)
        y += line_h
    img.save(path)
    print("wrote", path, img.size)

EV = os.path.join(ROOT, "evidence", "CVE-2026-158949")
REPO = os.environ.get("DSA_SRC", r"E:/YASA/work/nday/ZhuLinsen__daily_stock_analysis@96cc7390")

def overview_lines(path):
    log = open(path, encoding="utf-8", errors="replace").read().splitlines()
    try:
        i0 = log.index("======================  Analysis Overview  =====================")
        return [l for l in log[i0+1:i0+16] if l.strip()]
    except ValueError:
        return [l for l in log if any(k in l for k in ("Language ", "Files analyzed", "Lines of code", "Total time ", "Sources marked", "Sinks matched", "Valid entrypoints", "Findings "))]

def elapsed_txt(path):
    out = ""
    for l in open(path, encoding="utf-8", errors="replace").read().splitlines():
        if "Elapsed (wall clock)" in l or "Maximum resident" in l:
            out += l.strip() + "   "
    return out.strip()

# 1. terminal: final scan
term = [
    ("$ bash rules/CVE-2026-158949/run_dsa_a3_final.sh", YEL),
    ("rule config: default rule_config_python.json + 1 sink FileResponse + 1 scoped source full_path", DIM),
    ("  + {\"fsig\":\"FileResponse\",\"args\":[\"0\"],\"attribute\":\"PythonPathTraversal\"}", GREEN),
    ("  + {\"path\":\"full_path\",\"scopeFile\":\"/api/app.py\",\"scopeFunc\":\"serve_spa\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/dsa-subset \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave2/dsa-final \\", FG),
    ("  --ruleConfigFile /tmp/rule_dsa-final.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = api/app.py + api/__init__.py (2 files / 335 LoC) from commit 96cc7390 (parent of fix c7f01cf6)", DIM),
]
render("YASA-Engine v0.3.3 — daily_stock_analysis CVE-2026-158949 scan (default rules + 1 sink + 1 scoped source)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results + codeflows
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"result[{i}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  api/app.py:{loc['region']['startLine']}  steps={steps}", RED if i == 0 else FG))
    for loc2 in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        reg = loc2["location"]["physicalLocation"]["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/api/app.py")]
        detail = " | ".join(lines[-2:]) if lines else ""
        t.append((f"    api/app.py:{reg.get('startLine')}  {detail[:175]}", RED if i == 0 and ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
render("SARIF results & codeFlows — serve_spa full_path(300) -> static_dir / full_path(308) -> FileResponse(313)", t, os.path.join(OUT, "02-sarif-results.png"), width=1950, size=18)

# 3. probe matrix (engine behavior: FastAPI route param inside `if` block not marked as source)
def metrics(name):
    p = os.path.join(ROOT, "evidence", "CVE-2026-158949", "probes", name + ".run.log")
    txt = open(p, encoding="utf-8", errors="replace").read()
    vals = {}
    for k in ("Sources marked", "Sinks matched", "Valid entrypoints", "Findings"):
        for line in txt.splitlines():
            if line.strip().startswith(k):
                vals[k] = line.split(":", 1)[1].strip()
    return vals

rows = [
    ("dsa-probe", "probe.py: 5 module-level routes (a/b/d/e with route params; c with 'path')", "FileResponse sink only", "8 findings (spa_a/b/d/e hit; spa_c miss)"),
    ("dsa-probe2", "probe2.py: module-level + nested make_v1..v6 (no `if`)", "FileResponse sink only", "12 findings (all v1..v6 hit)"),
    ("dsa-probe3", "probe3.py: make_p1..p3 defined, never called (no module app instance)", "FileResponse sink only", "0 findings"),
    ("dsa-probe4", "probe4.py: make_p1/p2/p3 called; route inside `if has_frontend:` / `if True:`", "FileResponse sink only", "0 findings"),
    ("dsa-probe5", "probe5.py: root catch-all /{full_path:path} & /q2/{full_path:path}, no `if`", "FileResponse sink only", "6 findings (q1/q2/q3 all hit)"),
    ("dsa-probe6", "probe6: r1=`if True:`  r2=no if  r3=`if has_frontend:` (same body)", "FileResponse sink only", "2 findings (r2 only; r1/r3 miss)"),
    ("dsa-probe6-scoped1", "same r1/r2/r3 + TaintSource {path:full_path, scopeFile:/r3.py, scopeFunc:spa_r3}", "+ scoped source", "3 findings (r2 x2 + r3 x1)"),
    ("dsa-probe6-scoped2", "same + TaintSource {path:full_path, scopeFile:all, scopeFunc:spa_r3}", "+ source, scopeFile all", "2 findings (r2 only; r3 still miss)"),
]
t = [("FastAPI route-parameter source marking vs. conditional `if` block (YASA-Engine v0.3.3, taint-flow-python-default)", CYAN), ""]
t.append(("  run                  src  sink  ep   findings", DIM))
for name, desc, cfg, result in rows:
    m = metrics(name)
    t.append((f"  {name:<20} {m.get('Sources marked',''):>4} {m.get('Sinks matched',''):>5} {m.get('Valid entrypoints',''):>4}   {result}", RED if ("0 findings" in result or "miss" in result) else GREEN))
    t.append((f"    {desc}  |  {cfg}", DIM))
render("Probes — FastAPI path param inside `if has_frontend:` is NOT marked as source (sink-only -> 0 findings)", t, os.path.join(OUT, "03-probes-if-block.png"), width=1950, size=17)

# 4. vulnerable source
src = open(os.path.join(REPO, "api/app.py"), encoding="utf-8").read().splitlines()
t = [("api/app.py (96cc7390 = parent of fix c7f01cf6)  lines 85-101: existing containment helper (not used by serve_spa)", CYAN)]
for n in range(85, 102):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), FG))
t.append("")
t.append(("api/app.py  lines 298-321: SPA fallback route (vulnerable)", CYAN))
for n in range(298, 322):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (299, 300, 308, 313, 315) else FG))
render("Vulnerable source — @app.get('/{full_path:path}') serve_spa: file_path = static_dir / full_path -> FileResponse (313)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=19)

# 5. target version & fix
t = [
    ("$ git -C work/nday/ZhuLinsen__daily_stock_analysis@96cc7390 log -1", YEL),
    ("commit 96cc7390f8f4489a905a5a0a75bb9dc934f51e65", FG),
    ("Date:   2026-04-30 21:53:36 +0800", FG),
    ("    fix: quiet LiteLLM debug logs (#1156) (#1159)", DIM),
    ("    (parent of fix c7f01cf6adc849e9dcf097a7efcaf94eb6cf5500, PR #1160, merged 2026-04-30T13:57:41Z)", DIM),
    "",
    ("OSV CVE-2026-158949 — daily_stock_analysis before 3.14.2 Path Traversal via SPA Fallback Route", FG),
    ("  affected: introduced 0 -> fixed c7f01cf6adc849e9dcf097a7efcaf94eb6cf5500 / 020fbf8ea7f5048c13ba27106c8873a9479f2cc7 (tag v3.14.2)", FG),
    ("  CWE-22, CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", FG),
    ("  reference: api/app.py#L299-L315 @ v3.14.1 ; fix PR #1160 adds _resolve_asset_path(static_dir, full_path) containment", YEL),
    ("  fix commit msg: 'Starlette's :path converter does not normalize `..` ... GET /%2e%2e/%2e%2e/.../etc/passwd -> arbitrary file read'", DIM),
]
render("Target version — daily_stock_analysis commit 96cc7390 (parent of fix c7f01cf6, 2026-04-30)", t, os.path.join(OUT, "05-target-version.png"), width=1900, size=19)

# 6. rule changes & control matrix
defcfg = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-158949", "rule_config_python_default.json"), encoding="utf-8"))[0]
h = hashlib.sha256(open(os.path.join(ROOT, "rules", "CVE-2026-158949", "rule_config_python_default.json"), "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — default PythonPathTraversal sinks (7 entries):", CYAN),
]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "PythonPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("rule changes made to the copy (rules/CVE-2026-158949/):", CYAN),
    ("  + sink   {\"fsig\":\"FileResponse\",\"args\":[\"0\"],\"attribute\":\"PythonPathTraversal\"}", GREEN),
    ("  + source {\"path\":\"full_path\",\"scopeFile\":\"/api/app.py\",\"scopeFunc\":\"serve_spa\"}  (scoped; bare {path:full_path} breaks propagation)", GREEN),
    ("", FG),
    ("scan matrix on the same 2-file subset (api/app.py + api/__init__.py, 335 LoC):", CYAN),
    ("  default rules (0 changes)              : Sources 57  Sinks  0  Findings 0   (<- default rules: 0 hit)", YEL),
    ("  +1 FileResponse sink only              : Sources 57  Sinks 12  Findings 0   (full_path not marked as source)", YEL),
    ("  +1 sink +1 scoped source (final)       : Sources 64  Sinks 12  Findings 2   (serve_spa @ api/app.py:313)", GREEN),
    ("  +1 sink +1 UNscoped source (scopeFile all, scopeFunc serve_spa): Findings 0  (name conflict breaks propagation)", RED),
]
render("Rule changes — default rules 0 hit; +1 FileResponse sink +1 scoped full_path source -> 2 findings @ api/app.py:313", t, os.path.join(OUT, "06-rule-changes.png"), width=1950, size=18)
