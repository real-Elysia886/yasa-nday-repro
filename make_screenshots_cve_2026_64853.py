# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-64853 (versitygw CopyObject/UploadPartCopy copy-source traversal) with PIL.

All content comes from real artifacts in evidence/CVE-2026-64853/ (SARIF, run logs, run.time) and from the
vulnerable source files of commit 7416c53b. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-64853"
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
REPO = os.environ.get("VERSITY_SRC", r"E:/YASA/work/nday/versity__versitygw@7416c53b")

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

# 1. terminal
term = [
    ("$ bash rules/CVE-2026-64853/run_scan.sh w36-versity-final2 /root/yasa-work/nday/versity-subset-w36b golang ...", YEL),
    ("rule config: default rule_config_go.json + 2 scoped TaintSource (input.CopySource / upi.CopySource) + 1 sink os.Open GoPathTraversal + 2 entrypoints ONLY_CUSTOM", DIM),
    ("  + entrypoint {attribute:HTTP, filePath:/backend/posix/posix.go, funcReceiverType:Posix, functionName:CopyObject}", GREEN),
    ("  + entrypoint {attribute:HTTP, filePath:/backend/posix/posix.go, funcReceiverType:Posix, functionName:UploadPartCopy}", GREEN),
    ("  + source {\"path\":\"CopySource\",\"className\":\"s3response.CopyObjectInput\",\"scopeFile\":\"/backend/posix/posix.go\",\"scopeFunc\":\"CopyObject\"}", GREEN),
    ("  + source {\"path\":\"CopySource\",\"className\":\"*s3.UploadPartCopyInput\",\"scopeFile\":\"/backend/posix/posix.go\",\"scopeFunc\":\"UploadPartCopy\"}", GREEN),
    ("  + sink   {\"calleeType\":\"os\",\"fsig\":\"Open\",\"args\":[\"*\"],\"attribute\":\"GoPathTraversal\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/versity-subset-w36b \\", FG),
    ("  --language golang --checkerPackIds taint-flow-golang-default --workerCount 0 --entrypointMode ONLY_CUSTOM \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w36-versity-final2 --ruleConfigFile /tmp/rule_w36-versity-final2.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run-final.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run-final.time")), DIM),
    ("  subset = backend + s3api/utils + s3api/controllers/object-put.go + auth + s3err + s3response + ... (132 go files / 36,363 LoC)", DIM),
    ("  from commit 7416c53b (parent of fix 67aaa80d, v1.7.0, GHSA-4j3m-92w4-89g3)", DIM),
]
render("YASA-Engine v0.3.3 — versitygw CVE-2026-64853 scan (ONLY_CUSTOM posix CopyObject/UploadPartCopy + 2 scoped sources + 1 os.Open sink)", term, os.path.join(OUT, "01-terminal-subset-run.png"), width=2000, size=17)

# 2. SARIF results
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (entry CopyObject / UploadPartCopy; 5 x os.Open GoPathTraversal + 12 x json.Unmarshal GoDeserializationGadget noise)" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"result[{i:<2}] entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  posix.go:{loc['region']['startLine']}  steps={steps}", RED if si.get("sinkRule") == "Open" else DIM))
render("SARIF results — result[2]/[3]/[4] CopyObject -> os.Open @ posix.go:5223 ; result[13]/[14] UploadPartCopy -> os.Open @ posix.go:3391", t, os.path.join(OUT, "02-sarif-results.png"), width=1900, size=17)

# 3. codeflows (condensed: key nodes)
def flow_lines(r, maxlines=46):
    out = []
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        mark = ("SOURCE:" in detail or "SINK:" in detail or "ParseCopySource" in detail or "joinPathWithTrailer" in detail or "objPath" in detail or "srcObject" in detail)
        out.append((f"    {l['location']['message']['text']:<7} posix.go:{reg.get('startLine')}  {detail[:120]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else (FG if mark else DIM)))
    return out

t = [("report.sarif — result[2] (CopyObject -> os.Open 5223, 41 steps; only key nodes highlighted) and result[13] (UploadPartCopy -> os.Open 3391, 29 steps)", CYAN), ""]
for idx in (2, 13):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ backend/posix/posix.go:{r['locations'][0]['physicalLocation']['region']['startLine']}", RED))
    t += flow_lines(r)
    t.append("")
render("codeFlows — input.CopySource(5150, SOURCE) -> backend.ParseCopySource(*input.CopySource)(5150) -> srcObject -> joinPathWithTrailer(srcBucket, srcObject)(5222) -> objPath -> os.Open(objPath)(5223, SINK)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=15)

# 4. vulnerable: ParseCopySource vs ValidateCopySource
common = open(os.path.join(REPO, "backend/common.go"), encoding="utf-8").read().splitlines()
t = [("backend/common.go (7416c53b = parent of fix 67aaa80d)  lines 230-270: ParseCopySource — splits raw ?versionId= BEFORE url.QueryUnescape", CYAN)]
for n in range(230, 271):
    if n-1 < len(common):
        t.append((f"{n:>4}  " + common[n-1].replace("\t", "    "), RED if n in (232, 245, 246, 250, 252, 257, 262) else FG))
render("Vulnerable backend parser — backend.ParseCopySource: raw LastIndex(\"?versionId=\") (245) then QueryUnescape(rawSource) (252) -> srcObject keeps decoded ../ payload", t, os.path.join(OUT, "04-vulnerable-parse-copysource.png"), width=1900, size=16)

utils = open(os.path.join(REPO, "s3api/utils/utils.go"), encoding="utf-8").read().splitlines()
t = [("s3api/utils/utils.go  lines 1043-1071: ValidateCopySource — QueryUnescape FIRST (1046), then Cut on decoded \"?versionId=\" (1055)", CYAN)]
for n in range(1043, 1072):
    t.append((f"{n:>4}  " + utils[n-1].replace("\t", "    "), RED if n in (1045, 1046, 1055, 1059) else FG))
render("Controller validator — ValidateCopySource: decode FIRST then split decoded ?versionId=; the benign key 'safe' passes IsObjectNameValid (traversal hidden in the validator's versionId part)", t, os.path.join(OUT, "05-validate-copysource.png"), width=1900, size=16)

# 5. vulnerable posix
posix = open(os.path.join(REPO, "backend/posix/posix.go"), encoding="utf-8").read().splitlines()
t = [("backend/posix/posix.go  lines 5136-5160 (CopyObject) and 5218-5226: ParseCopySource -> ... -> joinPathWithTrailer(srcBucket, srcObject) -> os.Open(objPath)", CYAN)]
for n in range(5136, 5160):
    t.append((f"{n:>4}  " + posix[n-1].replace("\t", "    "), RED if n in (5136, 5150, 5151) else FG))
t.append("")
for n in range(5218, 5227):
    t.append((f"{n:>4}  " + posix[n-1].replace("\t", "    "), RED if n in (5222, 5223) else FG))
t.append("")
t.append(("backend/posix/posix.go  lines 3270-3315, 3360-3392: UploadPartCopy (same ParseCopySource -> objPath -> os.Open)", CYAN))
for n in list(range(3270, 3273)) + list(range(3312, 3317)) + list(range(3366, 3372)) + list(range(3388, 3393)):
    t.append((f"{n:>4}  " + posix[n-1].replace("\t", "    "), RED if n in (3270, 3314, 3368, 3369, 3391) else FG))
render("Vulnerable sink — posix.CopyObject 5150 ParseCopySource(*input.CopySource) ... 5222 objPath := joinPathWithTrailer(srcBucket, srcObject) -> 5223 os.Open(objPath); UploadPartCopy 3314 -> 3368 objPath -> 3391 os.Open", t, os.path.join(OUT, "06-vulnerable-posix.png"), width=1950, size=16)

# 6. target version & fix
t = [
    ("$ git -C work/nday/versity__versitygw@7416c53b log -1", YEL),
    ("commit 7416c53ba6c9cac5fc60b5f1047cc38b03d7dbe0", FG),
    ("Date:   2026-07-02 21:31:25 -0700", FG),
    ("    Merge pull request #2224 from versity/ben/service-example", DIM),
    ("    (parent of fix 67aaa80d999f225724c90f8f9f562e4163075580 'fix: copy-source parsing mismatch that could bypass path validation', 2026-07-03T04:40:37Z)", DIM),
    "",
    ("OSV CVE-2026-64853 (GHSA-4j3m-92w4-89g3, GO-2026-7100) — Versity Gateway: CopyObject/UploadPartCopy object-key path traversal", FG),
    ("  affected: introduced 0 -> fixed 1.7.0 (67aaa80d / 8a3dbcf9 tag v1.7.0) ; CWE-180, CWE-22", FG),
    ("  CVSS v3.1: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N ; POSIX/ScoutFS backends affected (S3-proxy/Azure not)", FG),
    ("  fix 67aaa80d (backend/common.go ParseCopySource): url.QueryUnescape(copySourceHeader) FIRST (whole header), then Cut(decoded, \"?versionId=\")", YEL),
    ("  so backend and ValidateCopySource split on the same decoded string; test: 'bucket/safe%3FversionId%3D..%2f..%2fsecret.txt' -> object 'safe', versionId '../../secret.txt'", DIM),
]
render("Target version — versitygw commit 7416c53b (parent of fix 67aaa80d, v1.7.0, 2026-07-02)", t, os.path.join(OUT, "07-target-version.png"), width=1950, size=17)

# 7. rule changes & matrix
defp = os.path.join(ROOT, "rules", CVE, "rule_config_go_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [(f"rule_config_go.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — GoPathTraversal sinks (9, no os.Open) & entrypoint/source coverage:", CYAN)]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "GoPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("  default checkers: gin / go-restful / beego / gorilla-mux / gRPC / main / cobra / urfave ; NO fiber-entrypoint checker, NO fiber source", YEL),
    ("", FG),
    ("rule changes made to the copy (rules/CVE-2026-64853/):", CYAN),
    ("  + 2 entrypoints (ONLY_CUSTOM): Posix.CopyObject, Posix.UploadPartCopy (posix.go)   [fiber router not recognized by default collection]", GREEN),
    ("  + 2 scoped TaintSource: CopySource in CopyObject (className s3response.CopyObjectInput) / UploadPartCopy (className *s3.UploadPartCopyInput)", GREEN),
    ("  + 1 sink: {\"calleeType\":\"os\",\"fsig\":\"Open\",\"args\":[\"*\"],\"attribute\":\"GoPathTraversal\"}   (default has no os.Open/os.ReadFile)", GREEN),
    ("", FG),
    ("scan matrix (subset 132 go files / 36,363 LoC, commit 7416c53b):", CYAN),
    ("  all dirs, default rules, BOTH entrypoints          : Sources 0  Valid entrypoints 0  Findings 0   (fiber handlers/Fiber ctx not recognized)", YEL),
    ("  smaller subset, default rules, BOTH                : Sources 0  Valid entrypoints 0  Findings 0", YEL),
    ("  subset, default rules, ONLY_CUSTOM ctrl CopyObject+UploadPartCopy : Sources 0  Valid 2  Findings 0  (fiber ctx.Get is not a source)", YEL),
    ("  ONLY_CUSTOM posix.CopyObject + scoped CopySource + default sinks  : Sources 4  Valid 1  Findings 8  (12? -> 8 Unmarshal GoDeserializationGadget only, NO path finding)", YEL),
    ("  final: + os.Open sink + UploadPartCopy source     : Sources 8  Valid 2  Findings 17 = 5 Open/GoPathTraversal + 12 Unmarshal/GoDeserializationGadget", GREEN),
    ("     CopyObject -> os.Open @ posix.go:5223 (result[2]/[3]/[4], 41/41/42 steps); UploadPartCopy -> os.Open @ posix.go:3391 (result[13]/[14], 29/44 steps)", GREEN),
]
render("Rule changes — default 0 findings (fiber + no os.Open sink + no CopySource source); +2 entrypoints +2 scoped sources +1 os.Open sink -> 5 GoPathTraversal findings @ posix.go:5223 / 3391", t, os.path.join(OUT, "08-rule-changes.png"), width=2000, size=16)
