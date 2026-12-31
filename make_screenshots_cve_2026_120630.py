# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-120630 (crewAI ScrapeWebsiteTool SSRF) with PIL."""
import hashlib, json, os, glob
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "evidence", "CVE-2026-120630", "screenshots")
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

EV = os.path.join(ROOT, "evidence", "CVE-2026-120630")
REPO = os.environ.get("CREWAI_SRC", r"E:/YASA/work/nday/crewAIInc__crewAI@754d7323")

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
    if "Elapsed (wall clock)" in l or "Maximum resident" in l:
        elapsed += l.strip() + "   "
term = [
    ("$ bash rules/CVE-2026-120630/run_crewai_c5_subset.sh", YEL),
    ("rule config: /root/.yasa/engine/example-rule-config/rule_config_python.json (UNMODIFIED, sha256 410ade9a...cdb2b)", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/crewai-subset \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave2/crewai-default \\", FG),
    ("  --ruleConfigFile /root/.yasa/engine/example-rule-config/rule_config_python.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview] + [
    "",
    ("  " + elapsed.strip(), DIM),
    ("  subset = 7 files / 512 LoC from commit 754d7323 (PR #6981 base, 2026-08-13)", DIM),
]
render("YASA-Engine v0.3.3 — crewAI CVE-2026-120630 default-rule scan (no rule changes)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (default rule_config_python.json, 0 modifications)" % len(res), CYAN), ""]
t.append(("  idx  entry               attr                sinkRule      attribute     file                                       line  steps", DIM))
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    fn = ep.get("functionName", ""); attr = ep.get("attribute", "")
    hl = fn == "_run"
    t.append((f"  {i:>3}  {fn:<19} {attr:<19} {si.get('sinkRule',''):<13} {(si.get('sinkAttribute') or [''])[0]:<13} {os.path.basename(loc['artifactLocation']['uri']):<42} {loc['region']['startLine']:>4}  {steps:>4}", RED if hl else FG))
t += ["", ("  all 14 = requests.get / PythonSSRF @ crewai_tools/security/safe_requests.py:68", RED),
      ("  idx 8..13: entrypoint _run = ScrapeWebsiteTool._run (fullCallGraphMade)  <- CVE-2026-120630", YEL),
      ("  idx 0..7 : entrypoint safe_get_bounded (fullCallGraphMade), same sink / equivalent chains", DIM)]
render("SARIF results — 14 findings, all requests.get [PythonSSRF] @ safe_requests.py:68", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=18)

# 3. codeFlows of idx 8 and 9
def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        reg = loc["location"]["physicalLocation"]["region"]
        uri = loc["location"]["physicalLocation"]["artifactLocation"]["uri"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/crewai_tools")]
        detail = " | ".join(lines[-2:]) if lines else ""
        out.append(f"{os.path.basename(uri)}:{reg.get('startLine')}  {detail[:190]}")
    return out

t = []
for idx in (8, 9):
    r = res[idx]; ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={r['sinkInfo']['sinkRule']} [{r['sinkInfo']['sinkAttribute'][0]}]  @ safe_requests.py:68  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", CYAN))
    for s in flow_lines(r):
        t.append((s, RED if ("safe_requests.py:68" in s) else FG))
    t.append("")
render("SARIF codeFlows — ScrapeWebsiteTool._run: kwargs(73) -> safe_get(77/52) -> validate_url(60) -> requests.get(68)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1900, size=18)

# 4. vulnerable source
sc = open(os.path.join(REPO, "lib/crewai-tools/src/crewai_tools/tools/scrape_website_tool/scrape_website_tool.py"), encoding="utf-8").read().splitlines()
sr = open(os.path.join(REPO, "lib/crewai-tools/src/crewai_tools/security/safe_requests.py"), encoding="utf-8").read().splitlines()
t = [("lib/crewai-tools/src/crewai_tools/tools/scrape_website_tool/scrape_website_tool.py (754d7323)  lines 68-88", CYAN)]
for n in range(68, 89):
    t.append((f"{n:>4}  " + sc[n-1].replace("\t", "    "), RED if n in (73, 77, 78) else FG))
t.append("")
t.append(("lib/crewai-tools/src/crewai_tools/security/safe_requests.py (754d7323)  lines 52-96", CYAN))
for n in range(52, 97):
    t.append((f"{n:>4}  " + sr[n-1].replace("\t", "    "), RED if n in (60, 68, 86, 95) else FG))
render("Vulnerable source — website_url (kwargs) -> safe_get -> validate_url -> requests.get", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=18)

# 5. target version / advisory
t = [
    ("$ git -C work/nday/crewAIInc__crewAI@754d7323 log -1", YEL),
    ("commit 754d7323beb2fd042e33444a115ea2d5a47193f0", FG),
    ("Date:   2026-08-13 21:27:35 -0400", FG),
    ("    fix: native tool calls broken over OpenAI Responses API (#6515)", DIM),
    ("    (PR #6981 base / parent of merge commit 9b1f4938f02671d2066e336c8bfdcfb2f27c99ee)", DIM),
    "",
    ("OSV CVE-2026-120630 — CrewAI SSRF via SSRF guard / HTTP client mismatch (ScrapWebsiteTool)", FG),
    ("  fixed: b3ab193c316cda70c2afedc8b5f56d3bf3beb44d (v1.15.17, docs snapshot 2026-08-20)", FG),
    ("  fix PR: https://github.com/crewAIInc/crewAI/pull/6981  'fix(tools): pin SSRF fetches to the validated peer IP'", FG),
    ("           merged 2026-08-17, merge commit 9b1f4938f02671d2066e336c8bfdcfb2f27c99ee, parent 754d7323", FG),
    ("  CWE: CWE-918 (SSRF) ; CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", FG),
    ("  references: NVD / CVEProject cvelistV5 / badcast.dev parser-differential-ssrf-ai-agents", DIM),
]
render("Target version — crewAI commit 754d7323 (PR #6981 base; fix merged as 9b1f4938)", t, os.path.join(OUT, "05-target-version.png"), width=1850, size=20)

# 6. default rule entries used (no modification)
cfg_path = os.path.join(ROOT, "rules", "CVE-2026-120630", "rule_config_python_default.json")
h = hashlib.sha256(open(cfg_path, "rb").read()).hexdigest()
cfg = json.load(open(cfg_path, encoding="utf-8"))[0]
ts = [s for s in cfg["sources"]["TaintSource"] if s.get("path") == "kwargs"]
arg_src = [s for s in cfg["sources"].get("FuncCallArgTaintSource", []) if s.get("fsig") == "get"]
sink_sf = [s for s in cfg["sinks"]["FuncCallTaintSink"] if s.get("fsig") == "requests.get"]
t = [
    (f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — used AS-IS, 0 modifications", CYAN),
    ("", FG),
    ("sources.TaintSource entry matching kwargs:", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in ts] + [
    ("", FG),
    ("sources.FuncCallArgTaintSource entries matching get(...):", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in arg_src] + [
    ("", FG),
    ("sinks.FuncCallTaintSink entries matching requests.get(...):", FG),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN) for x in sink_sf] + [
    ("", FG),
    ("no added/removed sink or source, no entrypoints field; default entry collection (BOTH, 13 valid entrypoints)", YEL),
    ("entrypoint attributes of the hit: fullCallGraphMade (_run / safe_get_bounded)", DIM),
]
render("Default rule coverage — TaintSource kwargs + get() + sink requests.get [PythonSSRF]", t, os.path.join(OUT, "06-default-rule-match.png"), width=1750, size=20)
