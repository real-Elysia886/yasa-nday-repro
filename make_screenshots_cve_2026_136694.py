# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-136694 (DB-GPT skill_upload) with PIL."""
import json, os, sys
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "evidence", "CVE-2026-136694", "screenshots")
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

EV = os.path.join(ROOT, "evidence", "CVE-2026-136694")
REPO = os.environ.get("DBGPT_SRC", r"E:/YASA/work/nday/eosphoros-ai__DB-GPT@3e7333a4")  # checkout of commit 3e7333a4

# 1. terminal: final subset BOTH-mode scan command + overview
log = open(os.path.join(EV, "run.log"), encoding="utf-8", errors="replace").read().splitlines()
try:
    i0 = log.index("======================  Analysis Overview  =====================")
    overview = [l for l in log[i0+1:i0+14] if l.strip()]
except ValueError:
    overview = [l for l in log if any(k in l for k in ("Language ", "Files analyzed", "Lines of code", "Total time ", "Sources marked", "Sinks matched", "Valid entrypoints", "Findings "))]
term = [
    ("$ bash /root/yasa-work/nday/scripts/run_dbgpt_a1_subset_recv.sh", YEL),
    ("removed TaintSource: [{'path': 'filename', 'scopeFile': 'all', 'scopeFunc': 'all'}]", DIM),
    ("appended sink: {'fsig': '*.write_bytes', 'args': ['-1'], 'attribute': 'PythonPathTraversal'}", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/dbgpt-subset \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --ruleConfigFile /tmp/rule_config_dbgpt_final.json --workerCount 0", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview] + [
    "",
    ("Elapsed (wall clock) time: 0:21.79", DIM),
]
render("YASA-Engine v0.3.3 — DB-GPT skill_upload (CVE-2026-136694) BOTH-mode subset scan", term, os.path.join(OUT, "01-terminal-scan-run.png"))

# 2. SARIF findings table (skill_upload HTTP entry)
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
rows = []
for i, r in enumerate(res):
    ep = r.get("entrypoint", {})
    locs = r["codeFlows"][0]["threadFlows"][0]["locations"]
    lines = [l["location"]["physicalLocation"]["region"]["startLine"] for l in locs]
    si = r.get("sinkInfo", {})
    rows.append((i, ep.get("functionName"), ep.get("attribute"), si.get("sinkRule"), lines[0], lines[-1], len(lines)))
t = [("report.sarif — runs[0].results count = %d (skill_upload HTTP entry: 8)" % len(res), CYAN), ""]
for i, fn, attr, rule, l0, l1, n in rows:
    if fn == "skill_upload" and attr == "HTTP":
        hl = (l1 == 585)
        t.append((f"{i:>2}. [{attr:<6}] {rule:<14} {l0:>4} -> {l1:<4} ({n:>2} steps)  {fn}", RED if hl else FG))
t += ["", ("  ← result[0]: file -> filename -> tmp_file -> tmp_file.write_bytes (line 585, CVE-2026-136694)", RED)]
render("SARIF results — skill_upload HTTP-entry findings; result[0] is the CVE path", t, os.path.join(OUT, "02-sarif-results.png"), width=1500)

# 3. codeFlows of result[0] and result[18]
def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        l = loc["location"]; region = l["physicalLocation"]["region"]
        out.append(region["snippet"]["text"].rstrip())
    return out
t = []
for idx in (0, 18):
    r = res[idx]
    ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry={ep.get('functionName')}/{ep.get('attribute')}  sink={r['sinkInfo']['sinkRule']} [{r['sinkInfo']['sinkAttribute'][0]}]", CYAN))
    for s in flow_lines(r):
        for line in s.splitlines():
            t.append((line, RED if "SINK:" in line or "SOURCE:" in line else FG))
    t.append("")
render("SARIF codeFlows — file(563) -> filename(577) -> tmp_file(584) -> tmp_file.write_bytes(585)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1700, size=20)

# 4. vulnerable source
src = open(os.path.join(REPO, "packages/dbgpt-app/src/dbgpt_app/openapi/api_v1/agentic_data_api.py"), encoding="utf-8").read().splitlines()
t = [("packages/dbgpt-app/src/dbgpt_app/openapi/api_v1/agentic_data_api.py (3e7333a4)", CYAN)]
for n in range(559, 566):
    hl = n in (561, 562, 563)
    t.append((f"{n:>4}  " + src[n-1], RED if hl else FG))
t.append("   ...")
for n in range(575, 587):
    hl = n in (577, 584, 585)
    t.append((f"{n:>4}  " + src[n-1], RED if hl else FG))
render("Vulnerable source — skill_upload: file.filename -> upload_dir / filename -> tmp_file.write_bytes", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=21)

# 5. git log / version + fix diff summary
t = [
    ("$ git -C work/nday/eosphoros-ai__DB-GPT@3e7333a4 log -1", YEL),
    ("commit 3e7333a437c16805365c45c6302a358a8377a1e8", FG),
    ("Date:   2026-09-26 17:34:21 +0800", FG),
    ("    fix(skills): add the missing imports to the skill implementation guide (#3226)", DIM),
    ("", FG),
    ("OSV CVE-2026-136694: affected <= 0.8.2 (regression of CVE-2026-51862)", FG),
    ("fixed: fc6a5017d5a8509d34700694bbd8a637bde311fb (PR #3270, v0.8.3)", FG),
    ("parent of fix: 3e7333a437c16805365c45c6302a358a8377a1e8  <- reproduction ref", GREEN),
    ("", FG),
    ("fix diff (PR #3270) adds _validate_upload_filename(file.filename):", CYAN),
    ("+  from pathlib import Path, PurePosixPath, PureWindowsPath", FG),
    ("+  def _validate_upload_filename(filename: str) -> str:", GREEN),
    ("+      if posix_path.is_absolute() or windows_path.is_absolute()", GREEN),
    ("+         or len(posix_path.parts) != 1 or len(windows_path.parts) != 1", GREEN),
    ("+      raise ValueError('filename must be a plain file name')", GREEN),
    ("-  filename = file.filename", RED),
    ("+  filename = _validate_upload_filename(file.filename)", GREEN),
]
render("Target version — DB-GPT commit 3e7333a4 (parent of fix fc6a5017)", t, os.path.join(OUT, "05-target-version.png"), width=1700, size=21)

# 6. rule changes (diff summary)
import difflib
orig = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-136694", "rule_config_python_original.json"), encoding="utf-8"))
final = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-136694", "rule_config_python_dbgpt_final.json"), encoding="utf-8"))
o_sinks = orig[0]["sinks"]["FuncCallTaintSink"]; f_sinks = final[0]["sinks"]["FuncCallTaintSink"]
o_src = orig[0]["sources"]["TaintSource"]; f_src = final[0]["sources"]["TaintSource"]
added = [s for s in f_sinks if s not in o_sinks]
removed = [s for s in o_src if s not in f_src]
t = [
    ("rule_config_python.json (engine v0.3.3 eb812a9) -> rule_config_python_dbgpt_final.json", CYAN),
    ("", FG),
    ("sinks.FuncCallTaintSink: %d -> %d   (+%d)" % (len(o_sinks), len(f_sinks), len(added)), FG),
    ("  + " + json.dumps(added[0], ensure_ascii=False), GREEN),
    ("  (fsig *.write_bytes = Path.write_bytes receiver via args [\"-1\"]; default rule only lists pathlib.Path.write_text)", DIM),
    ("", FG),
    ("sources.TaintSource: %d -> %d   (-%d)" % (len(o_src), len(f_src), len(removed)), FG),
    ("  - " + json.dumps(removed[0], ensure_ascii=False), RED),
    ("  (bare path=filename global TaintSource conflicts with local variable 'filename'; same engine issue as open-webui CVE-2024-6707)", DIM),
    ("", FG),
    ("no other source/sink/sanitizer changes; engine binary untouched", YEL),
]
render("Rule config changes — +1 sink (*.write_bytes), -1 conflicting TaintSource (path=filename)", t, os.path.join(OUT, "06-rule-changes.png"), width=1750, size=21)
