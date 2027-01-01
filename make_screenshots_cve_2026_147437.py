# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-147437 (KServe model agent S3/GCS path traversal) with PIL."""
import hashlib, json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-147437"
OUT = os.path.join(ROOT, "evidence", CVE, "screenshots")
EV = os.path.join(ROOT, "evidence", CVE)
os.makedirs(OUT, exist_ok=True)
MONO = r"C:\Windows\Fonts\CascadiaMono.ttf"
MONOB = r"C:\Windows\Fonts\CascadiaCode.ttf"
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


REPO = os.environ.get("KSERVE_SRC", r"E:/YASA/work/nday/kserve__kserve@v0.21.0")


def overview_lines(path):
    log = open(path, encoding="utf-8", errors="replace").read().splitlines()
    try:
        i0 = log.index("======================  Analysis Overview  =====================")
        return [l for l in log[i0 + 1:i0 + 16] if l.strip()]
    except ValueError:
        return [l for l in log if any(k in l for k in ("Language ", "Files analyzed", "Lines of code", "Total time ", "Sources marked", "Sinks matched", "Valid entrypoints", "Findings "))]


def elapsed_txt(path):
    out = ""
    for l in open(path, encoding="utf-8", errors="replace").read().splitlines():
        if "Elapsed (wall clock)" in l or "Maximum resident" in l:
            out += l.strip() + "   "
    return out.strip()


# 1. terminal: final scan (ONLY_CUSTOM 2 entrypoints + 2 scoped sources storageUri)
term = [
    ("$ bash rules/CVE-2026-147437/run_scan.sh w47-kserve-uri /root/yasa-work/nday/kserve-subset-w47 \\", YEL),
    ("      golang taint-flow-golang-default rules/CVE-2026-147437/rule_config_go_w47_uri.json ONLY_CUSTOM", YEL),
    ("rule config: default rule_config_go.json + ONLY_CUSTOM 2 entrypoints + 2 scoped TaintSource storageUri (0 sinks changed):", DIM),
    ("  entrypoints: S3Provider.DownloadModel @ /pkg/agent/storage/s3.go ; GCSProvider.DownloadModel @ /pkg/agent/storage/gcs.go", GREEN),
    ("  + {\"path\":\"storageUri\",\"scopeFile\":\"/pkg/agent/storage/s3.go\",\"scopeFunc\":\"DownloadModel\"}", GREEN),
    ("  + {\"path\":\"storageUri\",\"scopeFile\":\"/pkg/agent/storage/gcs.go\",\"scopeFunc\":\"DownloadModel\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/kserve-subset-w47 \\", FG),
    ("  --language golang --checkerPackIds taint-flow-golang-default --workerCount 0 --entrypointMode ONLY_CUSTOM \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave4/w47-kserve-uri --ruleConfigFile /tmp/rule_w47-kserve-uri.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = 11 go files / 2,037 LoC (pkg/agent, pkg/agent/storage, cmd/agent/main.go) from tag v0.21.0 = d1482554", DIM),
]
render("YASA-Engine v0.3.3 - KServe CVE-2026-147437 scan (ONLY_CUSTOM 2 entrypoints + 2 scoped sources storageUri)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary
res = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))["runs"][0]["results"]
t = [
    ("report.sarif (ONLY_CUSTOM 2 entrypoints + 2 scoped sources storageUri) - runs[0].results = %d" % len(res), CYAN),
    ("report-default-rule.sarif (BOTH, 0 changes): Valid entrypoints 1 (cmd/agent/main.main) / Sources 0 / Findings 0", YEL),
    ("report-onlycustom-default.sarif (ONLY_CUSTOM 5 entries, default rules): Findings 2 - pseudo source Create(fileName) call itself", YEL),
    "",
    ("  findings (all GoPathTraversal, SOURCE = storageUri parameter):", CYAN),
]
for i, r in enumerate(res):
    ep = r["entrypoint"]; loc = r["locations"][0]["physicalLocation"]; si = r["sinkInfo"]
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"  idx {i:>2}  entry={ep.get('filePath').split('/')[-1]} DownloadModel  sink={si['sinkRule']} [{(si['sinkAttribute'] or [''])[0]}] @ {loc['artifactLocation']['uri'].split('/')[-1]}:{loc['region']['startLine']}  steps={steps}", RED))
t += [
    "",
    ("  S3  : os.Remove @ s3.go:86 x4 (10/11/22/20 steps), Create @ utils.go:77 x2 (14/15 steps)", FG),
    ("  GCS : os.Remove @ gcs.go:107 x3 (13/14/24 steps), Create @ utils.go:77 x2 (17/18 steps)", FG),
    ("  path: storageUri -> prefix -> paginator/iterator -> object key -> subObjectKey/objectValue -> filepath.Join -> file sink", DIM),
]
render("SARIF results - 11 x GoPathTraversal: os.Remove @ s3.go:86 / gcs.go:107, os.Create @ utils.go:77", t, os.path.join(OUT, "02-sarif-results.png"), width=1950, size=19)


def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        pl = loc["location"]["physicalLocation"]; reg = pl["region"]
        name = pl["artifactLocation"]["uri"].split("/")[-1]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/pkg/")]
        detail = " | ".join(lines[-2:]) if lines else ""
        out.append(f"{name}:{reg.get('startLine')}  {detail[:175]}")
    return out


# 3. codeFlows of result[0], result[2], result[6], result[8]
t = []
for idx in (0, 2, 6, 8):
    r = res[idx]; ep = r["entrypoint"]; loc = r["locations"][0]["physicalLocation"]
    t.append((f"result[{idx}]  entry={ep.get('filePath').split('/')[-1]}.DownloadModel ({ep.get('attribute')})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}] @ {loc['artifactLocation']['uri'].split('/')[-1]}:{loc['region']['startLine']}  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", CYAN))
    for s in flow_lines(r):
        t.append((s, RED if ("SOURCE:" in s or "SINK:" in s) else FG))
    t.append("")
render("SARIF codeFlows - storageUri -> prefix -> paginator/it.Next() -> subObjectKey/objectValue -> filepath.Join -> os.Remove / Create -> os.Create", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1950, size=16)

# 4. vulnerable source
s3 = open(os.path.join(REPO, "pkg/agent/storage/s3.go"), encoding="utf-8").read().splitlines()
gc = open(os.path.join(REPO, "pkg/agent/storage/gcs.go"), encoding="utf-8").read().splitlines()
ut = open(os.path.join(REPO, "pkg/agent/storage/utils.go"), encoding="utf-8").read().splitlines()
t = [("pkg/agent/storage/s3.go (v0.21.0 = d1482554)  lines 51-95  (S3Provider.DownloadModel: filepath.Join with subObjectKey -> os.Remove / Create)", CYAN)]
for n in range(51, 96):
    if s3[n - 1].strip() == "":
        continue
    t.append((f"{n:>4}  " + s3[n - 1].replace("\t", "    "), RED if n in (51, 55, 59, 63, 65, 71, 76, 80, 81, 86, 90) else FG))
t += ["", ("pkg/agent/storage/gcs.go  lines 37-58 and 88-112  (GCSProvider.DownloadModel -> GCSObjectDownloader.Download)", CYAN)]
for n in list(range(37, 59)) + list(range(94, 113)):
    if gc[n - 1].strip() == "":
        continue
    t.append((f"{n:>4}  " + gc[n - 1].replace("\t", "    "), RED if n in (37, 39, 43, 46, 51, 53, 57, 94, 101, 102, 107, 111) else FG))
t += ["", ("pkg/agent/storage/utils.go  lines 68-78  (Create -> os.Create(filepath.Clean(fileName)))", CYAN)]
for n in range(68, 79):
    t.append((f"{n:>4}  " + ut[n - 1].replace("\t", "    "), RED if n in (68, 74, 77) else FG))
render("Vulnerable source - filepath.Join(modelDir, modelName, objectKey-derived path) without '..' rejection / containment -> os.Remove + os.Create", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1950, size=15)

# 5. target version
t = [
    ("$ gh api repos/kserve/kserve/git/ref/tags/v0.21.0 --jq .object.sha", YEL),
    ("d1482554fc4f66dd41aee70e01f5174e24f265bd   (2026-09-24T20:10:37Z 'release: prepare release v0.21.0 (#6288)')", FG),
    ("OSV CVE-2026-147437 last_affected = d1482554fc4f66dd41aee70e01f5174e24f265bd (tag v0.21.0); no fixed event", FG),
    ("", FG),
    ("PR #5714 (state=closed, merged=false): title 'fix(agent): contain object storage downloads'", FG),
    ("  head 4a25431d74ac49ca979d1f4e62e0b74477d99313 'fix(agent): preserve normalized object download paths'", FG),
    ("  parent de9ac881f4bb3cd58d42b8f3d87a339f8f7e42fe ; base 011612a9f73001ecbcbbbce4ce08a66373ab7bc7", FG),
    ("  main at de9ac881 already refactored to createLocalModelFile (os.OpenRoot + fs.ValidPath; rejects '..' before Clean)", DIM),
    ("  PR #5714 diff (vs de9ac881): utils.go rejects '..' segments before path.Clean, path.Clean, fs.ValidPath(cleaned)", GREEN),
    ("", FG),
    ("OSV CVE-2026-147437 - KServe through 0.21.0 Path Traversal via Model Agent S3 and GCS Downloads", FG),
    ("  CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", FG),
    ("  references: pkg/agent/storage/gcs.go#L100-L114, pkg/agent/storage/s3.go#L76-L105 @ v0.21.0", FG),
]
render("Target version - kserve tag v0.21.0 (d1482554, OSV last_affected); PR #5714 closed/unmerged, main de9ac881 refactored", t, os.path.join(OUT, "05-target-version.png"), width=1950, size=19)

# 6. rule changes
h = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_go_default.json"), "rb").read()).hexdigest()
t = [
    (f"rule_config_go.json (v0.3.3, sha256 {h[:12]}...{h[-5:]}) - default GoPathTraversal sinks include:", CYAN),
    ("  os.Remove, os.RemoveAll, os.Create, os.Rename, os.OpenFile  (all args [*])", FG),
    ("default rules BOTH: 1 entrypoint (cmd/agent/main.main) / Sources 0 / Findings 0", YEL),
    ("", FG),
    ("rule_config_go_w47_uri.json = default sinks unchanged + 2 scoped TaintSource + 2 ONLY_CUSTOM entrypoints:", CYAN),
    ("  entrypoints: S3Provider.DownloadModel (/pkg/agent/storage/s3.go), GCSProvider.DownloadModel (/pkg/agent/storage/gcs.go)", GREEN),
    ("  + {\"path\":\"storageUri\",\"scopeFile\":\"/pkg/agent/storage/s3.go\",\"scopeFunc\":\"DownloadModel\"}", GREEN),
    ("  + {\"path\":\"storageUri\",\"scopeFile\":\"/pkg/agent/storage/gcs.go\",\"scopeFunc\":\"DownloadModel\"}", GREEN),
    ("  no sinks added/removed; --entrypointMode ONLY_CUSTOM", DIM),
    ("", FG),
    ("  result: Sources 60 / Valid entrypoints 2 / Findings 11 (os.Remove x7, os.Create @ utils.go:77 x4)", GREEN),
    ("  diagnostic (scoped subObjectKey / objectValue instead): Findings 8, 3-10 step flows (evidence report-scoped-objectkey.sarif)", DIM),
]
render("Rule changes - ONLY_CUSTOM 2 entrypoints + 2 scoped TaintSource storageUri; default GoPathTraversal sinks detect os.Remove / os.Create", t, os.path.join(OUT, "06-rule-changes.png"), width=1950, size=18)
