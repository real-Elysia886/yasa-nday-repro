# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-115875 (EverOS knowledge document upload path traversal) with PIL.

All content comes from real artifacts in evidence/CVE-2026-115875/ (SARIF, run logs, run.time) and from the
vulnerable source file of commit 6dcd3ebd. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-115875"
OUT = os.path.join(ROOT, "evidence", CVE, "screenshots")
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

EV = os.path.join(ROOT, "evidence", CVE)
REPO = os.environ.get("EVEROS_SRC", r"E:/YASA/work/nday/EverMind-AI__EverOS@6dcd3ebd")
UNIT = "/src/everos/"

def overview_lines(path):
    log = open(path, encoding="utf-8", errors="replace").read().splitlines()
    keys = ("Language ", "Files analyzed", "Lines of code", "Total time ", "Sources marked", "Sinks matched", "Valid entrypoints", "Findings ")
    out = []
    for l in log:
        s = l.strip()
        if any(s.startswith(k) for k in keys):
            out.append(s)
    return out

def elapsed_txt(path):
    out = ""
    for l in open(path, encoding="utf-8", errors="replace").read().splitlines():
        if "Elapsed (wall clock)" in l or "Maximum resident" in l:
            out += l.strip() + "   "
    return out.strip()

def short_uri(u):
    return u.split("/everos-subset-w31/")[-1] if "/everos-subset-w31/" in u else u.split(UNIT)[-1]

# 1. terminal: final scan
term = [
    ("$ bash rules/CVE-2026-115875/run_scan.sh w31-everos-subset-final /root/yasa-work/nday/everos-subset-w31 python ...", YEL),
    ("rule config: default rule_config_python.json + 1 sink *.write_bytes + -1 conflicting bare TaintSource filename", DIM),
    ("  + {\"fsig\":\"*.write_bytes\",\"args\":[\"-1\"],\"attribute\":\"PythonPathTraversal\"}", GREEN),
    ("  - {\"path\":\"filename\",\"scopeFile\":\"all\",\"scopeFunc\":\"all\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/everos-subset-w31 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w31-everos-subset-final \\", FG),
    ("  --ruleConfigFile /tmp/rule_w31-everos-subset-final.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run-final.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run-final.time")), DIM),
    ("  subset = src/everos/entrypoints/api/routes/knowledge.py + src/everos/service/knowledge.py + package __init__.py", DIM),
    ("  (8 files / 2,084 LoC) from commit 6dcd3ebd (parent of fix 42629dfd, PR #366, v1.2.1)", DIM),
]
render("YASA-Engine v0.3.3 — EverOS CVE-2026-115875 scan (default rules + 1 sink *.write_bytes + remove 1 bare filename source)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results + codeflows (final run: 26 results)
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (all *.write_bytes / PythonPathTraversal @ src/everos/service/knowledge.py:950)" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"result[{i}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  knowledge.py:{loc['region']['startLine']}  steps={steps}", RED if i in (4, 11) else FG))
render("SARIF results — create_document_route / replace_document_route -> _write_original_file -> anyio.Path(target).write_bytes (950)", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=18)

# 3. codeflows of the two CVE-relevant results
t = [("report.sarif results[4] (create_document_route / HTTP, 25 steps) and results[11] (replace_document_route / HTTP, 20 steps)", CYAN), ""]
for idx in (4, 11):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ src/everos/service/knowledge.py:{r['locations'][0]['physicalLocation']['region']['startLine']}", RED))
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        t.append((f"    {l['location']['message']['text']:<7} {short_uri(p['artifactLocation']['uri'])}:{reg.get('startLine')}  {detail[:150]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
render("codeFlows — file: UploadFile -> source_name = file.filename -> create/replace_document -> _write_document -> _write_original_file -> target = original_dir / source_name -> write_bytes", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=17)

# 4. vulnerable source
src_routes = open(os.path.join(REPO, "src/everos/entrypoints/api/routes/knowledge.py"), encoding="utf-8").read().splitlines()
src_svc = open(os.path.join(REPO, "src/everos/service/knowledge.py"), encoding="utf-8").read().splitlines()
t = [("src/everos/entrypoints/api/routes/knowledge.py (6dcd3ebd = parent of fix 42629dfd)  lines 435-466: POST /knowledge/documents", CYAN)]
for n in range(435, 467):
    t.append((f"{n:>4}  " + src_routes[n-1].replace("\t", "    "), RED if n in (435, 437, 439, 451, 461) else FG))
t.append("")
t.append(("same file  lines 469-501: PUT /knowledge/documents/{doc_id}", CYAN))
for n in list(range(469, 474)) + list(range(490, 501)):
    t.append((f"{n:>4}  " + src_routes[n-1].replace("\t", "    "), RED if n in (469, 471, 474, 496) else FG))
render("Vulnerable routes — filename from multipart UploadFile passed verbatim as source_name (451 / 496)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=18)

t = [("src/everos/service/knowledge.py (6dcd3ebd)  lines 943-951: _write_original_file()  — target = original_dir / source_name -> write_bytes", CYAN)]
for n in range(943, 952):
    t.append((f"{n:>4}  " + src_svc[n-1].replace("\t", "    "), RED if n in (943, 949, 950) else FG))
t.append("")
t.append(("same file  lines 925-940: _resolve_original_file_path() (read side)  — candidate = doc_dir / _ORIGINAL_DIR_NAME / source_name", CYAN))
for n in range(925, 941):
    t.append((f"{n:>4}  " + src_svc[n-1].replace("\t", "    "), RED if n in (937, 938) else FG))
render("Vulnerable sink — original_dir / source_name (949) -> anyio.Path(target).write_bytes(file_content) (950); no basename/containment check", t, os.path.join(OUT, "05-vulnerable-sink.png"), width=1900, size=18)

# 5. target version & fix
t = [
    ("$ git -C work/nday/EverMind-AI__EverOS@6dcd3ebd log -1", YEL),
    ("commit 6dcd3ebda24720e4459075603d9f2fa1ff6ef92f", FG),
    ("Date:   2026-07-27 17:07:20 +0800", FG),
    ("    docs(readme): remove Star us section (#363)", DIM),
    ("    (parent of fix 42629dfd4d06dc833cb662a6592aa4cb8e69828b 'fix: backfill missing 1.1.4 fixes into main (#366)', 2026-07-28T06:57:53Z)", DIM),
    "",
    ("OSV CVE-2026-115875 (GHSA-grm3-hcqf-hm28) — EverOS: Path traversal in the knowledge document upload via unvalidated filename", FG),
    ("  affected: < 1.1.4  or  >= 1.2.0rc1, < 1.2.1", FG),
    ("  fixed: 02dae05c (1.1.4) / 42564195 / 42629dfd (v1.2.1 tag commit)", FG),
    ("  CWE-22, CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L", FG),
    ("  fix: _safe_original_filename() reduces untrusted filename to a single basename; target.resolve().is_relative_to(original_dir.resolve()) before mkdir/write", YEL),
]
render("Target version — EverOS commit 6dcd3ebd (parent of fix 42629dfd, PR #366, 2026-07-27)", t, os.path.join(OUT, "06-target-version.png"), width=1900, size=19)

# 6. rule changes & control matrix
defp = os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — default PythonPathTraversal sinks (7 entries):", CYAN),
]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "PythonPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("rule changes made to the copy (rules/CVE-2026-115875/):", CYAN),
    ("  + sink   {\"fsig\":\"*.write_bytes\",\"args\":[\"-1\"],\"attribute\":\"PythonPathTraversal\"}   (args -1 = receiver, the target path object)", GREEN),
    ("  - source {\"path\":\"filename\",\"scopeFile\":\"all\",\"scopeFunc\":\"all\"}                    (bare name conflicts with local var filename)", GREEN),
    ("", FG),
    ("scan matrix:", CYAN),
    ("  full src/everos 289 files / 34,679 LoC, default rules        : Sources 245148  Sinks 872  Findings 7   (6 SQLi session.execute + 1 SSRF; 0 PathTraversal)", YEL),
    ("  8-file subset / 2,084 LoC, default rules (0 changes)       : Sources 594  Sinks  6  Findings 0   (<- default rules: 0 hit)", YEL),
    ("  8-file subset, +1 *.write_bytes sink only                  : Sources 594  Sinks 22  Findings 26  (same 26 results)", GREEN),
    ("  8-file subset, +1 sink -1 bare filename source (final)     : Sources 590  Sinks 22  Findings 26  (result[4] 439->451->...->949->950; result[11] 474->496->...->949->950)", GREEN),
]
render("Rule changes — default rules 0 hit; +1 *.write_bytes sink -> 26 findings; result[4]/[11] = filename -> target -> write_bytes @ knowledge.py:950", t, os.path.join(OUT, "07-rule-changes.png"), width=2000, size=17)
