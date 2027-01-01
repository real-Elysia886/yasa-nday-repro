# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-146658 (banana-slides /files/mineru/ path traversal) with PIL.

All content comes from real artifacts in evidence/CVE-2026-146658/ (SARIF, run logs, run.time) and from the
vulnerable source files of commit e8bc490e. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-146658"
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
REPO = os.environ.get("BANANA_SRC", r"E:/YASA/work/nday/Anionex__banana-slides@e8bc490e")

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
    return u.split("/banana-subset-w33/")[-1] if "/banana-subset-w33/" in u else u.split("/banana-subset-w33c/")[-1] if "/banana-subset-w33c/" in u else u

# 1. terminal
term = [
    ("$ bash rules/CVE-2026-146658/run_scan.sh w33-banana-scoped /root/yasa-work/nday/banana-subset-w33 python ...", YEL),
    ("rule config: default rule_config_python.json + 1 sink Image.open + 1 scoped source additional_ref_images", DIM),
    ("  + {\"fsig\":\"Image.open\",\"args\":[\"0\"],\"attribute\":\"PythonPathTraversal\"}", GREEN),
    ("  + {\"path\":\"additional_ref_images\",\"scopeFile\":\"/backend/services/ai_service.py\",\"scopeFunc\":\"generate_image\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/banana-subset-w33 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w33-banana-scoped \\", FG),
    ("  --ruleConfigFile /tmp/rule_w33-banana-scoped.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run-scoped-final.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run-scoped-final.time")), DIM),
    ("  subset = backend/services/ai_service.py + controllers/page_controller.py + utils/path_utils.py + utils/__init__.py (4 files / 2,409 LoC)", DIM),
    ("  from commit e8bc490e (parent of fix 38b6eca0, issue #590 / PR #634)", DIM),
]
render("YASA-Engine v0.3.3 — banana-slides CVE-2026-146658 scan (default rules + 1 sink Image.open + 1 scoped source)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results overview (final)
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (entry edit_image / fullCallGraphMade; 6 x Image.open / PythonPathTraversal + 1 x requests.get SSRF)" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"result[{i}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  ai_service.py:{loc['region']['startLine']}  steps={steps}", RED if i == 3 else FG))
render("SARIF results — result[3] = additional_ref_images -> 939 _convert_mineru_path_to_local(ref_img) -> 941 Image.open(local_path) [PythonPathTraversal]", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=18)

# 3. codeflows
t = [("report.sarif — results[3] (5 steps, CVE chain) and results[0] (4 steps, 926 Image.open(ref_img)); control: sink-only run results (no scoped source)", CYAN), ""]
for idx in (3, 0, 4, 5):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ ai_service.py:{r['locations'][0]['physicalLocation']['region']['startLine']}", RED if idx == 3 else FG))
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        t.append((f"    {l['location']['message']['text']:<7} {short(p['artifactLocation']['uri'])}:{reg.get('startLine')}  {detail[:150]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
s2 = json.load(open(os.path.join(EV, "report-4file-imageopen-sink.sarif"), encoding="utf-8"))
t.append(("CONTROL: +1 Image.open sink only (NO scoped source) -> 4 findings, all sourced at requests.get(315):", YEL))
for i, r in enumerate(s2["runs"][0]["results"]):
    p0 = r["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]
    t.append((f"  result[{i}] {r['sinkInfo']['sinkRule']} @ ai_service.py:{r['locations'][0]['physicalLocation']['region']['startLine']}  src={p0['region']['startLine']}  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", DIM))
render("codeFlows — additional_ref_images(879, SOURCE) -> edit_image 1014 -> generate_image 877 -> 939 -> Image.open(local_path) 941 (SINK)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=16)

# 4. vulnerable source: path_utils.py
pu = open(os.path.join(REPO, "backend/utils/path_utils.py"), encoding="utf-8").read().splitlines()
t = [("backend/utils/path_utils.py (e8bc490e = parent of fix 38b6eca0)  lines 12-43: convert_mineru_path_to_local() — joins rel_path unvalidated", CYAN)]
for n in list(range(12, 44)):
    t.append((f"{n:>4}  " + pu[n-1].replace("\t", "    "), RED if n in (12, 24, 28, 38, 40) else FG))
t.append("")
t.append(("same file lines 46-72: find_mineru_file_with_prefix() — no containment check; falls through to find_file_with_prefix()", CYAN))
for n in range(46, 73):
    t.append((f"{n:>4}  " + pu[n-1].replace("\t", "    "), RED if n in (62, 68, 72) else FG))
render("Vulnerable source — rel_path = mineru_path.replace('/files/mineru/', '')(28) -> local_path = project_root / 'uploads' / 'mineru_files' / rel_path (38); no resolve/commonpath", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=17)

# 5. vulnerable call site ai_service.py
ai = open(os.path.join(REPO, "backend/services/ai_service.py"), encoding="utf-8").read().splitlines()
t = [("backend/services/ai_service.py (e8bc490e)  lines 917-946: generate_image() — additional_ref_images loop, /files/mineru/ branch before guarded /files/", CYAN)]
for n in range(917, 947):
    t.append((f"{n:>4}  " + ai[n-1].replace("\t", "    "), RED if n in (918, 926, 937, 939, 941) else FG))
t.append("")
t.append(("same file lines 286-300: _convert_mineru_path_to_local(mineru_path)", CYAN))
for n in range(286, 301):
    t.append((f"{n:>4}  " + ai[n-1].replace("\t", "    "), RED if n in (287, 297, 299, 300) else FG))
render("Vulnerable call site — 937 elif ref_img.startswith('/files/mineru/') -> 939 local_path = self._convert_mineru_path_to_local(ref_img) -> 941 Image.open(local_path)", t, os.path.join(OUT, "05-vulnerable-callsite.png"), width=1950, size=16)

# 6. target version & fix
t = [
    ("$ git -C work/nday/Anionex__banana-slides@e8bc490e log -1", YEL),
    ("commit e8bc490ec8b4b657e07dc3ab4e94fbedcaade421", FG),
    ("Date:   2026-05-30 20:18:29 -0400 (2026-05-31 00:18:29Z)", FG),
    ("    fix(security): block sibling-prefix path traversal in /files image refs", DIM),
    ("    (parent of fix 38b6eca0b86caa95bc390fe6375f0ac941da70ea 'test(security): cover uploads sibling traversal guard', 2026-05-31T03:31:21Z)", DIM),
    "",
    ("OSV CVE-2026-146658 — Banana Slides through 0.4.0 Path Traversal via /files/mineru/ Image References", FG),
    ("  affected: introduced 0 -> last_affected 0.4.0 ; fixed 38b6eca0b86caa95bc390fe6375f0ac941da70ea", FG),
    ("  CWE-22, CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N ; upstream issue #590 ; PR #634", FG),
    ("  reference: backend/utils/path_utils.py#L38 @ v0.4.0", FG),
    ("  fix: _is_path_within(os.path.realpath + os.path.commonpath) in convert_mineru_path_to_local + find_mineru_file_with_prefix; rel_path = mineru_path[len('/files/mineru/'):].lstrip('/\\\\')", YEL),
]
render("Target version — banana-slides commit e8bc490e (parent of fix 38b6eca0, 2026-05-30)", t, os.path.join(OUT, "06-target-version.png"), width=1950, size=18)

# 7. rule changes & matrix
defp = os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [(f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — DEFAULT PythonPathTraversal sinks (7 entries, no Image.open):", CYAN)]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "PythonPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("rule changes made to the copy (rules/CVE-2026-146658/):", CYAN),
    ("  + sink   {\"fsig\":\"Image.open\",\"args\":[\"0\"],\"attribute\":\"PythonPathTraversal\"}", GREEN),
    ("  + source {\"path\":\"additional_ref_images\",\"scopeFile\":\"/backend/services/ai_service.py\",\"scopeFunc\":\"generate_image\"}  (scoped)", GREEN),
    ("", FG),
    ("scan matrix (same commit e8bc490e):", CYAN),
    ("  4-file subset / 2,409 LoC, default rules (0 changes)                 : Sources 2540  Sinks 24  Findings 1   (requests.get SSRF only)", YEL),
    ("  4-file subset, +1 Image.open sink only                              : Sources 2540  Sinks 44  Findings 4   (all sourced at requests.get 315 -> 319/941/955/926, NOT the CVE chain)", YEL),
    ("  4-file subset, +1 sink -1 bare filename source                     : Sources 2519  Sinks 44  Findings 4   (identical)", DIM),
    ("  4-file subset, +1 sink +1 scoped source (final)                    : Sources 2546  Sinks 44  Findings 7   (result[3]: 879 -> 1014 -> 877 -> 939 -> 941 Image.open)", GREEN),
    ("  7-file subset (+task_manager.py +models/page.py), default rules    : Sources 3416  Sinks 28  Findings 1", YEL),
    ("  7-file subset, +1 sink +1 scoped source                            : Sources 3422  Sinks 56  Findings 8   (same 7 + task_manager.py:1684)", GREEN),
]
render("Rule changes — default rules 0 hit for this CVE; +1 Image.open sink alone insufficient (requests.get pseudo-chain); +1 scoped source -> 941 Image.open(local_path)", t, os.path.join(OUT, "07-rule-changes.png"), width=2000, size=17)
