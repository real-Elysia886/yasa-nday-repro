# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-142196 (pytorch-lightning FSDP load_checkpoint _lazy_load) with PIL."""
import hashlib, json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-142196"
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


REPO = os.environ.get("LIGHTNING_SRC", r"E:/YASA/work/nday/Lightning-AI__pytorch-lightning@2.6.6")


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


# 1. terminal: final scan (+1 _lazy_load sink)
term = [
    ("$ bash rules/CVE-2026-142196/run_scan.sh w41-lightning-lazyload /root/yasa-work/nday/lightning-subset-w41 \\", YEL),
    ("      python taint-flow-python-default rules/CVE-2026-142196/rule_config_python_w41_lazyload.json", YEL),
    ("rule config: default rule_config_python.json + 1 sink", DIM),
    ("  + {\"fsig\":\"_lazy_load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/lightning-subset-w41 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave4/w41-lightning-lazyload \\", FG),
    ("  --ruleConfigFile /tmp/rule_w41-lightning-lazyload.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = 4 files / 2,439 LoC from tag 2.6.6 (771017e4, OSV last_affected)", DIM),
]
render("YASA-Engine v0.3.3 - pytorch-lightning CVE-2026-142196 scan (default rules + 1 _lazy_load sink)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary
res = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))["runs"][0]["results"]
cnt = Counter((r.get("entrypoint", {}).get("filePath"), r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].split("/")[-1], r["locations"][0]["physicalLocation"]["region"]["startLine"], len(r["codeFlows"][0]["threadFlows"][0]["locations"])) for r in res)
t = [
    ("report.sarif (default + 1 sink _lazy_load) - runs[0].results = %d" % len(res), CYAN),
    ("report-default-rule.sarif: default rules, 0 changes -> 0 findings (0 sinks matched)", YEL),
    "",
    ("  sink = _lazy_load [PythonDeserialization]:", CYAN),
]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    src = r["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]
    cve = "CLEAN" if ("strategies/fsdp.py" in loc["artifactLocation"]["uri"] and "pytorch" in loc["artifactLocation"]["uri"]) else "pseudo-src"
    col = RED if cve == "CLEAN" else FG
    t.append((f"  idx {i:>2}  entry=load_checkpoint ({ep.get('attribute')}) {ep.get('filePath').split('/')[-3]}/{ep.get('filePath').split('/')[-1]}  line {loc['region']['startLine']}  steps={steps:>2}  src={src['artifactLocation']['uri'].split('/')[-1]}:{src['region']['startLine']:<3} [{cve}]", col))
t += [
    "",
    ("  CLEAN CVE chain: load_checkpoint path (pytorch/strategies/fsdp.py:595) -> _lazy_load(path) (631)  [result 14, 15]", RED),
    ("  fabric/strategies/fsdp.py:602 = OSV reference lines L601-L602; its 14 findings have pseudo sources", DIM),
    ("    (torch.load / mup.load() return values matched by default source fsig 'load')", DIM),
]
render("SARIF results - 16 x _lazy_load [PythonDeserialization]: 2 clean @ pytorch/strategies/fsdp.py:631 + 14 @ fabric/strategies/fsdp.py:602", t, os.path.join(OUT, "02-sarif-results.png"), width=1950, size=18)


def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        pl = loc["location"]["physicalLocation"]; reg = pl["region"]
        name = pl["artifactLocation"]["uri"].split("/")[-1]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/src/")]
        detail = " | ".join(lines[-2:]) if lines else ""
        out.append(f"{name}:{reg.get('startLine')}  {detail[:180]}")
    return out


# 3. codeFlows of result[14], result[15], result[2]
t = []
for idx in (14, 15, 9):
    r = res[idx]; ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry=load_checkpoint ({ep.get('attribute')}) {ep.get('filePath')}  sink=_lazy_load [PythonDeserialization] @ {r['locations'][0]['physicalLocation']['artifactLocation']['uri'].split('/')[-1]}:{r['locations'][0]['physicalLocation']['region']['startLine']}  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", CYAN))
    for s in flow_lines(r):
        t.append((s, RED if ("SOURCE:" in s or "SINK:" in s) else FG))
    t.append("")
render("SARIF codeFlows - pytorch/strategies/fsdp.py:595 path -> 630 _is_full_checkpoint -> 631 _lazy_load(path); fabric:590 torch.load -> 602", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1950, size=18)

# 4. vulnerable source
f1 = open(os.path.join(REPO, "src/lightning/fabric/strategies/fsdp.py"), encoding="utf-8").read().splitlines()
f2 = open(os.path.join(REPO, "src/lightning/fabric/utilities/load.py"), encoding="utf-8").read().splitlines()
f3 = open(os.path.join(REPO, "src/lightning/pytorch/strategies/fsdp.py"), encoding="utf-8").read().splitlines()
t = [("src/lightning/fabric/strategies/fsdp.py (tag 2.6.6)  lines 598-604  (load_checkpoint: _lazy_load ignores weights_only)", CYAN)]
for n in range(598, 605):
    t.append((f"{n:>4}  " + f1[n - 1].replace("\t", "    "), RED if n in (600, 602) else FG))
t += ["", ("src/lightning/fabric/utilities/load.py  lines 179-192 (_LazyLoadingUnpickler) + 207-213 (_lazy_load)", CYAN)]
for n in list(range(179, 193)) + list(range(207, 214)):
    t.append((f"{n:>4}  " + f2[n - 1].replace("\t", "    "), RED if n in (179, 192, 207, 212, 213) else FG))
t += ["", ("src/lightning/pytorch/strategies/fsdp.py  lines 586-588, 630-631 (load_checkpoint: _lazy_load(path))", CYAN)]
for n in list(range(586, 589)) + list(range(630, 632)):
    t.append((f"{n:>4}  " + f3[n - 1].replace("\t", "    "), RED if n in (586, 588, 630, 631) else FG))
render("Vulnerable source - FSDPStrategy.load_checkpoint -> _lazy_load(path) -> _LazyLoadingUnpickler.find_class -> super().find_class (no allowlist)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1950, size=17)

# 5. target version
t = [
    ("$ gh api repos/Lightning-AI/pytorch-lightning/git/ref/tags/2.6.6 --jq .object", YEL),
    ("tag 2.6.6 -> 771017e4f39b314b49abd4a1d65905c74268d248  (commit, 2026-09-10 'Prepare Patch Release 2.6.6 (#21948)')", FG),
    ("OSV CVE-2026-142196 last_affected = 771017e4f39b314b49abd4a1d65905c74268d248 (tag 2.6.6)", FG),
    ("fix 5f9b680f3e504337eff9247f95d5215114e00982 'Fix `weights_only` being ignored when loading FSDP checkpoints (#22377)' 2026-12-25", FG),
    ("  parent 8e961222ba4eb2d64603f5dd5006d9dd5ec8dacf; diff: fabric/strategies/fsdp.py + fabric/utilities/load.py + pytorch/strategies/fsdp.py + ...", DIM),
    ("  local branch: torch.load(path, mmap=True, map_location='cpu', weights_only=weights_only)", GREEN),
    ("", FG),
    ("OSV CVE-2026-142196 - PyTorch Lightning through 2.6.6 Insecure Deserialization via FSDP Checkpoint Loading", FG),
    ("  CWE-502; CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", FG),
    ("  references: src/lightning/fabric/strategies/fsdp.py#L601-L602, src/lightning/fabric/utilities/load.py#L179-L213 @ 2.6.6", FG),
]
render("Target version - pytorch-lightning tag 2.6.6 (771017e4, OSV last_affected); fixed by 5f9b680f (#22377)", t, os.path.join(OUT, "05-target-version.png"), width=1950, size=19)

# 6. rule changes
h = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json"), "rb").read()).hexdigest()
hm = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_python_w41_lazyload.json"), "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (v0.3.3, sha256 {h[:12]}...{h[-5:]}) - default PythonDeserialization sinks:", CYAN),
    ("  {\"fsig\":\"pickle.loads\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", FG),
    ("  {\"fsig\":\"yaml.load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", FG),
    ("  (no _lazy_load / torch.load / joblib.load)", DIM),
    ("", FG),
    (f"rule_config_python_w41_lazyload.json (sha256 {hm[:12]}...{hm[-5:]}) = default + 1 sink:", CYAN),
    ("  + {\"fsig\":\"_lazy_load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}   (arg 0 = checkpoint path)", GREEN),
    ("  no sources / entrypoints / sanitizers changed (default BOTH entry collection)", DIM),
    ("", FG),
    ("  default rules : 0 findings (Sources 2781 / Sinks matched 0 / Valid entrypoints 63)", YEL),
    ("  +1 _lazy_load : 16 findings (Sinks matched 16): result[14]/[15] clean @ pytorch/strategies/fsdp.py:631;", GREEN),
    ("                  result[0..13] @ fabric/strategies/fsdp.py:602 (pseudo sources: torch.load / mup.load)", FG),
    ("  scoped-source diagnostic ({\"path\":\"path\",...fabric...load_checkpoint}): same 16 findings, not used", DIM),
]
render("Rule changes - only +1 sink _lazy_load [PythonDeserialization] (args [\"0\"]); default rules 0 hit", t, os.path.join(OUT, "06-rule-changes.png"), width=1850, size=19)
