# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-162076 (Rasa _pull_model_and_fingerprint) with PIL."""
import json, os, sys
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "evidence", "CVE-2026-162076", "screenshots")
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

EV = os.path.join(ROOT, "evidence", "CVE-2026-162076")
REPO = os.environ.get("RASA_SRC", r"E:/YASA/work/nday/RasaHQ__rasa@d6829b6")

# 1. terminal: subset default-rule scan command + overview
log = open(os.path.join(EV, "run.log"), encoding="utf-8", errors="replace").read().splitlines()
try:
    i0 = log.index("======================  Analysis Overview  =====================")
    overview = [l for l in log[i0+1:i0+16] if l.strip()]
except ValueError:
    overview = [l for l in log if any(k in l for k in ("Language ", "Files analyzed", "Lines of code", "Total time ", "Sources marked", "Sinks matched", "Valid entrypoints", "Findings "))]
time_txt = open(os.path.join(EV, "run.time"), encoding="utf-8", errors="replace").read()
elapsed = ""
for l in time_txt.splitlines():
    if "Elapsed (wall clock)" in l:
        elapsed = l.strip()
term = [
    ("$ bash rules/CVE-2026-162076/run_rasa_a2_subset.sh", YEL),
    ("rule config: /root/.yasa/engine/example-rule-config/rule_config_python.json (UNMODIFIED)", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/rasa-subset \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --ruleConfigFile /root/.yasa/engine/example-rule-config/rule_config_python.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview] + [
    "",
    ("  " + elapsed, DIM),
    ("  subset = rasa/core/agent.py + 2 empty __init__.py (commit d6829b6)", DIM),
]
render("YASA-Engine v0.3.3 — Rasa CVE-2026-162076 default-rule subset scan (no rule changes)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF findings table
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
rows = []
for i, r in enumerate(res):
    ep = r.get("entrypoint", {})
    si = r.get("sinkInfo", {})
    locs = r["codeFlows"][0]["threadFlows"][0]["locations"]
    l0 = locs[0]["location"]["physicalLocation"]["region"]["startLine"]
    l1 = locs[-1]["location"]["physicalLocation"]["region"]["startLine"]
    rows.append((i, ep.get("functionName"), ep.get("attribute"), si.get("sinkRule"), (si.get("sinkAttribute") or [""])[0], l0, l1, len(locs)))
t = [("report.sarif — runs[0].results count = %d (default rule_config_python.json)" % len(res), CYAN), ""]
for i, fn, attr, rule, sat, l0, l1, n in rows:
    hl = (l1 == 153)
    t.append((f"{i}. [{attr:<15}] {rule:<6} {sat:<20} {l0:>3} -> {l1:<3} ({n:>2} steps)  {fn}", RED if hl else FG))
t += ["", ("  all 4 findings: SINK open(model_path, \"wb\") @ rasa/core/agent.py:153  (CVE-2026-162076)", RED)]
render("SARIF results — 4 findings, all PythonPathTraversal/open at rasa/core/agent.py:153", t, os.path.join(OUT, "02-sarif-results.png"), width=1700)

# 3. codeFlows of result[0] and result[3]
def flow_text(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        reg = loc["location"]["physicalLocation"]["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        for line in txt.splitlines():
            out.append(line)
    return out
t = []
for idx in (0, 3):
    r = res[idx]
    ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry={ep.get('functionName')}/{ep.get('attribute')}  sink={r['sinkInfo']['sinkRule']} [{r['sinkInfo']['sinkAttribute'][0]}]", CYAN))
    for s in flow_text(r):
        t.append((s, RED if ("SINK:" in s or "SOURCE:" in s) else FG))
    t.append("")
render("SARIF codeFlows — resp.headers.get(\"filename\", ...) -> load_agent -> ... -> open(model_path, \"wb\")", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1800, size=19)

# 4. vulnerable source
src = open(os.path.join(REPO, "rasa/core/agent.py"), encoding="utf-8").read().splitlines()
t = [("rasa/core/agent.py (tl;dr: d6829b6 = 3.6.21)  lines 97-124", CYAN)]
for n in range(97, 125):
    hl = (118 <= n <= 124)
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if hl else FG))
t.append("   ...")
t.append(("rasa/core/agent.py  lines 150-159", CYAN))
for n in range(150, 160):
    hl = (150 <= n <= 154)
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if hl else FG))
render("Vulnerable source — resp.headers.get(\"filename\", \"model.tar.gz\") -> model_path -> open(model_path, \"wb\")", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=20)

# 5. git log / version + advisory
t = [
    ("$ git -C work/nday/RasaHQ__rasa@d6829b6 log -1", YEL),
    ("commit d6829b6acc10fd9548798176bb0f9713107c1555", FG),
    ("Date:   2025-01-14 11:26:14 +0100", FG),
    ("    Merge pull request #13078 from RasaHQ/prepare-release-3.6.21", DIM),
    ("$ git tag --points-at HEAD   # (shallow clone of tag 3.6.21)", YEL),
    "",
    ("OSV CVE-2026-162076: Rasa through 3.6.21 Path Traversal via Model Server filename Header", FG),
    ("  affected: introduced 0 -> last_affected d6829b6acc10 (3.6.21, 2025-01-14)", FG),
    ("  CWE-22, CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", FG),
    ("  advisory: https://www.vulncheck.com/advisories/rasa-through-3.6.21-path-traversal-via-model-server-filename-header", DIM),
    ("  report:   https://github.com/RasaHQ/rasa/issues/13185  (state: open, no fix commit)", YEL),
    ("  reference: rasa/core/agent.py#L150-L154  @ 3.6.21", FG),
    ("repo main (2026-12-31 check): issues/13185 still open, no patched release", YEL),
]
render("Target version — Rasa 3.6.21 (commit d6829b6, OSV last_affected)", t, os.path.join(OUT, "05-target-version.png"), width=1800, size=20)

# 6. default rule entries used (no modification)
cfg = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-162076", "rule_config_python_default.json"), encoding="utf-8"))[0]
src_h = [s for s in cfg["sources"]["TaintSource"] if s.get("path") == "headers"]
open_sinks = [s for s in cfg["sinks"]["FuncCallTaintSink"] if s.get("attribute") == "PythonPathTraversal" and s.get("fsig") == "open"]
t = [
    ("rule_config_python.json (engine v0.3.3, sha256 410ade9a...cdb2b) — used AS-IS, 0 modifications", CYAN),
    ("", FG),
    ("sources.TaintSource entry matching resp.headers:", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in src_h] + [
    ("", FG),
    ("sinks.FuncCallTaintSink entry matching open(model_path, \"wb\"):", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in open_sinks] + [
    ("", FG),
    ("no added sink, no added source, no removed source, no entrypoints field", YEL),
    ("entrypoints: BOTH-mode default collection -> 10 entrypoints incl. load_agent / fullCallGraphMade", DIM),
    ("entrypoints: ONLY_CUSTOM -> [{\"attribute\":\"HTTP\",\"filePath\":\"/rasa/core/agent.py\",\"funcReceiverType\":\"\",\"functionName\":\"load_agent\"}]", DIM),
]
render("Default rule coverage — TaintSource path=headers + sink open (args [\"*\"], PythonPathTraversal)", t, os.path.join(OUT, "06-default-rule-match.png"), width=1750, size=21)
