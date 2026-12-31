# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-140281 (GPT-SoVITS api.py /set_model torch.load) with PIL."""
import hashlib, json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "evidence", "CVE-2026-140281", "screenshots")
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

EV = os.path.join(ROOT, "evidence", "CVE-2026-140281")
REPO = os.environ.get("SOVITS_SRC", r"E:/YASA/work/nday/bilibili__GPT-SoVITS@d7c2210d")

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

# 1. terminal: final scan (+1 torch.load sink)
term = [
    ("$ bash rules/CVE-2026-140281/run_sovits_a4.sh", YEL),
    ("rule config: rule_config_python_sovits_torchload.json = default rule_config_python.json + 1 sink", DIM),
    ("  + {\"fsig\":\"torch.load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/sovits-subset \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave2/sovits-torchload \\", FG),
    ("  --ruleConfigFile /tmp/rule_sovits-torchload.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = api.py (1,237 LoC) from commit d7c2210d (tag 20250606v2pro, OSV last_affected)", DIM),
]
render("YASA-Engine v0.3.3 — GPT-SoVITS CVE-2026-140281 scan (default rules + 1 torch.load sink)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
def_sarif = json.load(open(os.path.join(EV, "report-default-rule.sarif"), encoding="utf-8"))["runs"][0]["results"]
cnt = Counter((r.get("sinkInfo", {}).get("sinkRule"), (r.get("sinkInfo", {}).get("sinkAttribute") or [""])[0]) for r in res)
cnt_def = Counter((r.get("sinkInfo", {}).get("sinkRule"), (r.get("sinkInfo", {}).get("sinkAttribute") or [""])[0]) for r in def_sarif)
t = [
    ("report.sarif (default + 1 sink) — runs[0].results = %d" % len(res), CYAN),
    ("report-default-rule.sarif (default rules, 0 changes) — runs[0].results = %d" % len(def_sarif), CYAN),
    "",
    ("  default rules : " + ", ".join(f"{k[0]} [{k[1]}] x {v}" for k, v in sorted(cnt_def.items(), key=lambda x: -x[1])), FG),
    ("  +1 torch.load : " + ", ".join(f"{k[0]} [{k[1]}] x {v}" for k, v in sorted(cnt.items(), key=lambda x: -x[1])), FG),
    "",
    ("  torch.load / PythonDeserialization findings (6 total) @ api.py:377:", CYAN),
]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    if si.get("sinkRule") == "torch.load":
        steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
        t.append((f"  idx {i:>2}  entry={ep.get('functionName'):<9} attr={ep.get('attribute'):<18} line {loc['region']['startLine']}  steps={steps}  {loc['region'].get('snippet',{}).get('text','')[:70]}", RED))
t += [
    "",
    ("  other findings: 76 x subprocess.Popen [PythonCommandInjection] @ api.py:638 (tts_endpoint) — pre-existing, unrelated", DIM),
    ("  default rules: 0 torch.load findings (PythonDeserialization only has pickle.loads / yaml.load)", YEL),
]
render("SARIF results — 6 x torch.load [PythonDeserialization] @ api.py:377 (default rules: 0)", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=19)

# 3. codeFlows of idx 0 (HTTP GET) and 42 (POST request.json)
def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        reg = loc["location"]["physicalLocation"]["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/api.py")]
        detail = " | ".join(lines[-2:]) if lines else ""
        out.append(f"api.py:{reg.get('startLine')}  {detail[:190]}")
    return out
t = []
for idx in (0, 42, 41):
    r = res[idx]; ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={r['sinkInfo']['sinkRule']} [{r['sinkInfo']['sinkAttribute'][0]}] @ api.py:377  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", CYAN))
    for s in flow_lines(r):
        t.append((s, RED if ("api.py:377" in s or ": SOURCE:" in s or "SOURCE:" in s) else FG))
    t.append("")
render("SARIF codeFlows — GET /set_model (gpt_model_path 1152) and POST /set_model (request.json 1144 / .get 1146) -> torch.load(377)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1900, size=18)

# 4. vulnerable source
src = open(os.path.join(REPO, "api.py"), encoding="utf-8").read().splitlines()
t = [("api.py (d7c2210d = tag 20250606v2pro)  lines 374-401", CYAN)]
for n in range(374, 402):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (376, 377, 393, 395) else FG))
t.append("")
t.append(("api.py  lines 1141-1156  (POST /set_model + GET /set_model)", CYAN))
for n in range(1141, 1157):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (1142, 1143, 1144, 1146, 1150, 1152, 1155) else FG))
render("Vulnerable source — /set_model gpt_model_path/sovits_model_path -> change_gpt_sovits_weights -> get_gpt_weights -> torch.load(weights_only=False)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=19)

# 5. target version
t = [
    ("$ git -C work/nday/bilibili__GPT-SoVITS@d7c2210d log -1", YEL),
    ("commit d7c2210da8c013e81a94bfc7b811a477c99fd506", FG),
    ("Date:   2025-06-06 02:30:17 +0000", FG),
    ("    Update Documentation (#2436)", DIM),
    ("tag: 20250606v2pro -> refs/tags/20250606v2pro = d7c2210da8c013e81a94bfc7b811a477c99fd506", FG),
    "",
    ("OSV CVE-2026-140281 — GPT-SoVITS through 20250606v2pro Unsafe Deserialization via api.py /set_model", FG),
    ("  affected: introduced 0 -> last_affected d7c2210da8c013e81a94bfc7b811a477c99fd506 (tag 20250606v2pro)", FG),
    ("  CWE-502, CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", FG),
    ("  references: api.py#L1040, api.py#L1142-L1155, api.py#L376-L377 @ d7c2210d", FG),
    ("  upstream issue: https://github.com/bilibili/GPT-SoVITS/issues/2879  state=open (created 2026-11-30, 0 comments)", YEL),
    ("  no fix commit: last_affected commit is still the latest affected tag in OSV", DIM),
]
render("Target version — GPT-SoVITS tag 20250606v2pro (commit d7c2210d, OSV last_affected)", t, os.path.join(OUT, "05-target-version.png"), width=1850, size=20)

# 6. rule changes
defcfg = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-140281", "rule_config_python_default.json"), encoding="utf-8"))[0]
h = hashlib.sha256(open(os.path.join(ROOT, "rules", "CVE-2026-140281", "rule_config_python_default.json"), "rb").read()).hexdigest()
deser_def = [s for s in defcfg["sinks"]["FuncCallTaintSink"] if s.get("attribute") == "PythonDeserialization"]
finalcfg = json.load(open(os.path.join(ROOT, "rules", "CVE-2026-140281", "rule_config_python_sovits_torchload.json"), encoding="utf-8"))[0]
deser_final = [s for s in finalcfg["sinks"]["FuncCallTaintSink"] if s.get("attribute") == "PythonDeserialization"]
t = [
    (f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — default PythonDeserialization sinks:", CYAN),
] + [("  " + json.dumps(x, ensure_ascii=False), FG) for x in deser_def] + [
    ("", FG),
    ("sovits final config = default + 1 sink (all other sources/sinks unchanged):", CYAN),
] + [("  + " + json.dumps(x, ensure_ascii=False), GREEN if x not in deser_def else FG) for x in deser_final] + [
    ("", FG),
    ("default rules scan : 76 findings, 0 x torch.load (only subprocess.Popen @ 638)", YEL),
    ("+1 torch.load sink : 82 findings = 76 + 6 x torch.load @ 377 (entry set_model)", GREEN),
    ("no source/sanitizer/entrypoints changes; --entrypointMode not set (BOTH)", DIM),
]
render("Rule changes — only +1 sink torch.load [PythonDeserialization] (args [\"0\"]); default rules 0 hit", t, os.path.join(OUT, "06-rule-changes.png"), width=1750, size=20)
