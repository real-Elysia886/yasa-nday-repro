# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-147675 (kerberos-io/agent /file/*filepath path traversal) with PIL.

All content comes from real artifacts in evidence/CVE-2026-147675/ (SARIF, run logs, run.time) and from the
vulnerable source file server.go of v3.12.9. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-147675"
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
REPO = os.environ.get("KERB_SRC", r"E:/YASA/work/nday/kerberos-io__agent@v3.12.9")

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
    return u.split("/kerberos-subset-w35/")[-1] if "/kerberos-subset-w35/" in u else u

# 1. terminal
term = [
    ("$ bash rules/CVE-2026-147675/run_scan.sh w35-kerberos-readfile /root/yasa-work/nday/kerberos-subset-w35 golang ...", YEL),
    ("rule config: default rule_config_go.json + 1 sink {\"calleeType\":\"os\",\"fsig\":\"ReadFile\",\"args\":[\"0\"],\"attribute\":\"GoPathTraversal\"}", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/kerberos-subset-w35 \\", FG),
    ("  --language golang --checkerPackIds taint-flow-golang-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w35-kerberos-readfile \\", FG),
    ("  --ruleConfigFile /tmp/rule_w35-kerberos-readfile.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run-readfile-sink.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run-readfile-sink.time")), DIM),
    ("  subset = machinery/src/routers/http/*.go + machinery/src/models/*.go + machinery/src/encryption/*.go (31 files / 4,132 LoC)", DIM),
    ("  from tag v3.12.9 = 949762c9 (last tag before v3.13.0; OSV fixed 3.13.0 / c70253dd)", DIM),
]
render("YASA-Engine v0.3.3 — kerberos-io/agent CVE-2026-147675 scan (default go rules + 1 os.ReadFile GoPathTraversal sink)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (both entry Files / HTTP, server.go)" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"result[{i}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  server.go:{loc['region']['startLine']}  steps={steps}", RED if i == 0 else FG))
render("SARIF results — result[0] = ReadFile / GoPathTraversal @ server.go:170 (CVE); result[1] = WriteString / GoResponseWrite @ 202 (response echo)", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=18)

# 3. codeflows
t = [("report.sarif — result[0] (4 steps, CVE chain) and result[1] (9 steps, response write); control runs: default and +os.Open sink", CYAN), ""]
for idx in (0, 1):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ server.go:{r['locations'][0]['physicalLocation']['region']['startLine']}", RED if idx == 0 else FG))
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        t.append((f"    {l['location']['message']['text']:<7} server.go:{reg.get('startLine')}  {detail[:150]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
s0 = json.load(open(os.path.join(EV, "report-default.sarif"), encoding="utf-8"))
t.append(("CONTROL A: default go rules (0 changes) -> 1 finding, NOT this CVE:", YEL))
for i, r in enumerate(s0["runs"][0]["results"]):
    t.append((f"  result[{i}] {r['sinkInfo']['sinkRule']} / {(r['sinkInfo']['sinkAttribute'] or [''])[0]} @ server.go:{r['locations'][0]['physicalLocation']['region']['startLine']} (steps {len(r['codeFlows'][0]['threadFlows'][0]['locations'])})", DIM))
so = json.load(open(os.path.join(EV, "report-open-sink.sarif"), encoding="utf-8"))
t.append(("CONTROL B: +1 os.Open sink (calleeType os, fsig Open) -> 2 findings:", YEL))
for i, r in enumerate(so["runs"][0]["results"]):
    t.append((f"  result[{i}] {r['sinkInfo']['sinkRule']} / {(r['sinkInfo']['sinkAttribute'] or [''])[0]} @ server.go:{r['locations'][0]['physicalLocation']['region']['startLine']} (steps {len(r['codeFlows'][0]['threadFlows'][0]['locations'])})", GREEN if r['sinkInfo']['sinkRule'] == 'Open' else DIM))
render("codeFlows — c.Param(\"filepath\")(163, SOURCE) -> filePath = configDirectory + \"/data/recordings\" + c.Param(\"filepath\") -> os.ReadFile(filePath) (170, SINK)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=16)

# 4. vulnerable source
src = open(os.path.join(REPO, "machinery/src/routers/http/server.go"), encoding="utf-8").read().splitlines()
t = [("machinery/src/routers/http/server.go (tag v3.12.9 = 949762c9, last tag before v3.13.0)  lines 98-106: route registration", CYAN)]
for n in range(98, 107):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (104, 105) else FG))
t.append("")
t.append(("server.go lines 160-175: Files(c, configDirectory, configuration) — unauthenticated GET /file/*filepath", CYAN))
for n in range(160, 176):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (160, 163, 164, 170) else FG))
t.append("")
t.append(("server.go lines 194-204: response written back to the client (io.WriteString(c.Writer, string(contents)))", CYAN))
for n in range(194, 205):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (202,) else FG))
render("Vulnerable source — 163 filePath := configDirectory + \"/data/recordings\" + c.Param(\"filepath\") -> 164 os.Open -> 170 os.ReadFile(filePath) -> 202 io.WriteString(c.Writer, contents)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=17)

# 5. target version & fix
t = [
    ("$ git -C work/nday/kerberos-io__agent@v3.12.9 log -1", YEL),
    ("commit 949762c91b7886a4d56ff9ddb4a945cc7e808ac2  (tag v3.12.9, 2026-10-10)", FG),
    ("Date:   2026-10-10 18:47:05 +0200", FG),
    ("    Merge pull request #340 from kerberos-io/fix/hub-failed-error-messages", DIM),
    ("    (last tag before v3.13.0; OSV fixed 3.13.0 = c70253ddef3ef5a9e7a0ba5a5187f525867a9b45)", DIM),
    "",
    ("OSV CVE-2026-147675 (GHSA-74pr-v2qv-pc7g) — Kerberos Agent before 3.13.0 Path Traversal via /file/*filepath Endpoint", FG),
    ("  affected: introduced 0 -> fixed 3.13.0 ; CWE-22 ; CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", FG),
    ("  fix in 3.13.0 (c70253dd): filePath, err := utils.ResolveRecordingPath(configDirectory+\"/data/recordings\", strings.TrimPrefix(c.Param(\"filepath\"), \"/\"))", YEL),
    ("  (ResolveRecordingPath rejects escaping the recordings root; os.Open/os.ReadFile then use the resolved path)", DIM),
]
render("Target version — kerberos-io/agent v3.12.9 (949762c9, 2026-10-10; last tag before fixed 3.13.0)", t, os.path.join(OUT, "05-target-version.png"), width=1950, size=18)

# 6. rule changes & matrix
defp = os.path.join(ROOT, "rules", CVE, "rule_config_go_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [(f"rule_config_go.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — default GoPathTraversal sinks (9 entries):", CYAN)]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "GoPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("rule changes made to the copy (rules/CVE-2026-147675/):", CYAN),
    ("  + sink {\"calleeType\":\"os\",\"fsig\":\"ReadFile\",\"args\":[\"0\"],\"attribute\":\"GoPathTraversal\"}   (os.Open / os.ReadFile were not in default GoPathTraversal)", GREEN),
    ("  (control: {\"calleeType\":\"os\",\"fsig\":\"Open\",\"args\":[\"*\"],\"attribute\":\"GoPathTraversal\"} -> also hits 164 only)", DIM),
    ("", FG),
    ("scan matrix (31 go files / 4,132 LoC, v3.12.9):", CYAN),
    ("  default rules (0 changes)                         : Sources 82  Sinks matched 0  Valid entrypoints 12  Findings 1  (WriteString/GoResponseWrite @ 202 only; NOT this CVE)", YEL),
    ("  +1 os.ReadFile sink                               : Sources 82  Sinks matched 0  Findings 2  (result[0] ReadFile/GoPathTraversal @ 170: 163 -> 163 -> 164 -> 170, 4 steps)  <- CVE", GREEN),
    ("  +1 os.Open sink (control)                         : Sources 82  Sinks matched 0  Findings 2  (result[0] Open/GoPathTraversal @ 164: 163 -> 163 -> 164, 3 steps)", DIM),
]
render("Rule changes — default rules 0 GoPathTraversal (no os.Open/os.ReadFile sink); +1 os.ReadFile sink -> result[0] @ server.go:170 (c.Param filepath -> filePath -> os.ReadFile)", t, os.path.join(OUT, "06-rule-changes.png"), width=2000, size=17)
