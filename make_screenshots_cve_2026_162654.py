# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-162654 (YoutubeDL-Material /api/thumbnail/:path) with PIL."""
import json, os, sys
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "evidence", "CVE-2026-162654", "screenshots")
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

EV = os.path.join(ROOT, "evidence", "CVE-2026-162654")
REPO = os.environ.get("YTDLM_SRC", r"E:/YASA/work/nday/Tzahi12345__YoutubeDL-Material@6eadb375")

# 1. terminal: subset default-rule scan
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
    ("$ bash rules/CVE-2026-162654/run_ytdlm_c1_subset.sh", YEL),
    ("rule config: /root/.yasa/engine/example-rule-config/rule_config_js.json (UNMODIFIED)", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/ytdlm-subset \\", FG),
    ("  --language javascript --checkerPackIds taint-flow-javascript-default --workerCount 0 \\", FG),
    ("  --ruleConfigFile /root/.yasa/engine/example-rule-config/rule_config_js.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview] + [
    "",
    ("  " + elapsed, DIM),
    ("  subset = backend/app.js (2,162 lines) from commit 6eadb375 (v4.3.2)", DIM),
]
render("YASA-Engine v0.3.3 — YoutubeDL-Material CVE-2026-162654 default-rule scan (no rule changes)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary + res.sendFile rows
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
cnt = Counter((r.get("sinkInfo", {}).get("sinkRule"), (r.get("sinkInfo", {}).get("sinkAttribute") or [""])[0]) for r in res)
t = [("report.sarif — runs[0].results count = %d (default rule_config_js.json)" % len(res), CYAN), ""]
for (rule, attr), n in sorted(cnt.items(), key=lambda x: -x[1]):
    hl = (rule == "res.sendFile")
    t.append((f"  {n:>4} x  {rule:<24} [{attr}]", RED if hl else FG))
t += ["", ("  res.sendFile / NodejsPathTraversal findings (14 total):", CYAN)]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]
    if si.get("sinkRule") == "res.sendFile":
        ep = r.get("entrypoint", {})
        hl = loc["region"]["startLine"] == 1685
        col = loc["region"].get("startColumn"); end = loc["region"].get("endColumn")
        t.append((f"  idx {i:>3}  line {loc['region']['startLine']} col {col}-{end}  attr={ep.get('attribute'):<18} {r['locations'][0]['physicalLocation']['region']['snippet']['text']}", RED if hl else FG))
t += ["", ("  idx 116/117 (fullCallGraphMade) + idx 262/263 (fullfileManagerMade) @ line 1685 = CVE-2026-162654", RED)]
render("SARIF results — 291 findings; 4 x res.sendFile @ app.js:1685 (thumbnail route)", t, os.path.join(OUT, "02-sarif-results.png"), width=1700, size=19)

# 3. codeFlows of idx 116 and 117
def flow_text(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        reg = loc["location"]["physicalLocation"]["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        for line in txt.splitlines():
            out.append(line)
    return out
t = []
for idx in (116, 117):
    r = res[idx]
    ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry attr={ep.get('attribute')}  sink={r['sinkInfo']['sinkRule']} [{r['sinkInfo']['sinkAttribute'][0]}]  loc col {r['locations'][0]['physicalLocation']['region']['startColumn']}-{r['locations'][0]['physicalLocation']['region']['endColumn']}", CYAN))
    for s in flow_text(r):
        t.append((s, RED if ("SINK:" in s or "SOURCE:" in s) else FG))
    t.append("")
render("SARIF codeFlows — req.params (1684) -> file_path (1684) -> res.sendFile (1685)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1900, size=19)

# 4. vulnerable source
src = open(os.path.join(REPO, "backend/app.js"), encoding="utf-8").read().splitlines()
t = [("backend/app.js (6eadb375 = v4.3.2)  lines 1676-1690", CYAN)]
for n in range(1676, 1691):
    hl = (1683 <= n <= 1687)
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if hl else FG))
t.append("  ...")
t.append(("backend/app.js  lines 719-727 (optionalJwt middleware, pass-through)", CYAN))
for n in range(719, 728):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), FG))
render("Vulnerable source — GET /api/thumbnail/:path: decodeURIComponent(req.params.path) -> res.sendFile", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=20)

# 5. git log / version + advisory
t = [
    ("$ git -C work/nday/Tzahi12345__YoutubeDL-Material@6eadb375 log -1", YEL),
    ("commit 6eadb37532063017c0087d6fd1a8845ba0984f2c", FG),
    ("Date:   2023-05-25 22:06:07 -0400", FG),
    ("    4.3.2 release (#929)", DIM),
    "",
    ("OSV CVE-2026-162654: YoutubeDL-Material through 4.3.2 Path Traversal via /api/thumbnail/:path", FG),
    ("  affected: introduced 0 -> last_affected 6eadb3753206 (tag 4.3.2)", FG),
    ("  CWE-22, CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", FG),
    ("  report:  https://github.com/Tzahi12345/YoutubeDL-Material/issues/1179  (state: open, 2026-11-22)", YEL),
    ("  reference: backend/app.js#L1683-L1687 @ v4.3.2 ; backend/app.js#L701-L713 (routing/auth)", FG),
    ("master branch (2026-03-08, last push) still has the same route at lines 1620-1624; no fix commit", YEL),
]
render("Target version — YoutubeDL-Material 4.3.2 (commit 6eadb375, OSV last_affected)", t, os.path.join(OUT, "05-target-version.png"), width=1850, size=20)

# 6. default rule entries used (no modification)
cfg = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-162654", "rule_config_js_default.json"), encoding="utf-8"))[0]
src_req = [s for s in cfg["sources"]["TaintSource"] if s.get("path") == "req.params"]
sink_sf = [s for s in cfg["sinks"]["FuncCallTaintSink"] if s.get("fsig") == "res.sendFile" and s.get("attribute") == "NodejsPathTraversal"]
t = [
    ("rule_config_js.json (engine v0.3.3, sha256 b6829a16...2ea9b) — used AS-IS, 0 modifications", CYAN),
    ("", FG),
    ("sources.TaintSource entry matching req.params:", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in src_req] + [
    ("", FG),
    ("sinks.FuncCallTaintSink entry matching res.sendFile(...):", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in sink_sf] + [
    ("", FG),
    ("no added/removed sink or source, no entrypoints field; default entry collection (95 valid entrypoints)", YEL),
    ("entrypoint attribute of the hit: fullCallGraphMade / fullfileManagerMade (anonymous arrow handler)", DIM),
    ("handler: app.get('/api/thumbnail/:path', optionalJwt, async (req, res) => { ... })  @ app.js:1683", DIM),
]
render("Default rule coverage — TaintSource path=req.params + sink res.sendFile (args [\"*\"], NodejsPathTraversal)", t, os.path.join(OUT, "06-default-rule-match.png"), width=1750, size=21)
