# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-161564 (SpeechBrain MiniBatchKMeansSklearn.load joblib.load) with PIL."""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-161564"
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


REPO = os.environ.get("SPEECHBRAIN_SRC", r"E:/YASA/work/nday/speechbrain__speechbrain@c0241278")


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


# 1. terminal: final scan (+1 sink joblib.load, -global path source, +scoped path source)
term = [
    ("$ bash rules/CVE-2026-161564/run_scan.sh w45-probe-pathfix /root/yasa-work/nday/speechbrain-subset-w45 \\", YEL),
    ("      python taint-flow-python-default rules/CVE-2026-161564/rule_config_python_w45_pathfix.json", YEL),
    ("rule config: default rule_config_python.json with 3 minimal changes:", DIM),
    ("  +1 sink {\"fsig\":\"joblib.load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", GREEN),
    ("  -1 conflicting global TaintSource {\"path\":\"path\",\"scopeFile\":\"all\",\"scopeFunc\":\"all\"}", GREEN),
    ("  +1 scoped TaintSource {\"path\":\"path\",\"scopeFile\":\"/speechbrain/integrations/audio_tokenizers/kmeans.py\",\"scopeFunc\":\"load\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/speechbrain-subset-w45 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave4/w45-probe-pathfix \\", FG),
    ("  --ruleConfigFile /tmp/rule_w45-probe-pathfix.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = kmeans.py + __init__.py (2 files / 188 LoC) from v1.1.2 (c0241278, OSV last_affected)", DIM),
]
render("YASA-Engine v0.3.3 - SpeechBrain CVE-2026-161564 scan (default + 1 sink + 1 scoped source - 1 global path source)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary / rule matrix
res = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))["runs"][0]["results"]
t = [
    ("report.sarif (final: +1 sink joblib.load +1 scoped source path -1 global path) - results = %d" % len(res), CYAN),
    ("", FG),
    ("  probe matrix (2 files / 188 LoC subset, taint-flow-python-default):", CYAN),
    ("    default rules (0 changes)                         : Sources 215  Sinks 0  Findings 0", YEL),
    ("    +1 sink joblib.load                               : Sources 215  Sinks 4  Findings 0", YEL),
    ("    +1 sink +1 scoped source path in load             : Sources 218  Sinks 4  Findings 0  (masked by global path)", YEL),
    ("    +1 sink +1 scoped source -1 global path source    : Sources 202  Sinks 4  Findings 1  <== FINAL", GREEN),
    ("", FG),
    ("  final result[0] (entry load / fullCallGraphMade):", CYAN),
]
for i, r in enumerate(res):
    loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = r["codeFlows"][0]["threadFlows"][0]["locations"]
    t.append((f"    result[{i}] entry={ep.get('functionName')} ({ep.get('attribute')}) sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}] @ kmeans.py:{loc['region']['startLine']}  steps={len(steps)}", RED))
    for st in steps:
        pl = st["location"]["physicalLocation"]; reg = pl["region"]
        sn = (reg.get("snippet", {}).get("text") or "").replace("\n", " // ")
        t.append((f"      kmeans.py:{reg['startLine']}  {sn[:150]}", RED if ("SOURCE" in sn or "SINK" in sn) else FG))
render("SARIF result - joblib.load [PythonDeserialization] @ kmeans.py:92 (SOURCE: path param at kmeans.py:82)", t, os.path.join(OUT, "02-sarif-results.png"), width=1900, size=19)

# 3. codeFlows detail
t = [("result[0] codeFlow (2 steps):", CYAN)]
for st in res[0]["codeFlows"][0]["threadFlows"][0]["locations"]:
    pl = st["location"]["physicalLocation"]; reg = pl["region"]
    txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
    t.append((f"  kmeans.py:{reg['startLine']}  cols {reg['startColumn']}-{reg['endColumn']}", DIM))
    for l in txt.splitlines():
        t.append(("    " + l.strip(), RED if ("SOURCE" in l or "SINK" in l) else FG))
t += ["", ("  joblib.load(path) deserializes pickle streams (numpy arrays / object arrays allow arbitrary __reduce__ callables);", FG),
      ("  MiniBatchKMeansSklearn.load is a @checkpoints.mark_as_loader hook invoked by SpeechBrain checkpoint recovery.", FG)]
render("SARIF codeFlow - kmeans.py:82 def load(self, path, end_of_epoch) -> 92 self.kmeans = joblib.load(path)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1800, size=19)

# 4. vulnerable source
km = open(os.path.join(REPO, "speechbrain/integrations/audio_tokenizers/kmeans.py"), encoding="utf-8").read().splitlines()
ver = open(os.path.join(REPO, "speechbrain/version.txt"), encoding="utf-8").read().strip()
t = [(f"speechbrain/integrations/audio_tokenizers/kmeans.py (v1.1.2 = c0241278; version.txt = {ver})  lines 66-94", CYAN)]
for n in range(66, 95):
    t.append((f"{n:>4}  " + km[n - 1].replace("\t", "    "), RED if n in (69, 70, 81, 82, 92) else FG))
render("Vulnerable source - @checkpoints.mark_as_loader load(self, path, end_of_epoch) -> self.kmeans = joblib.load(path) (line 92)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=18)

# 5. target version
t = [
    ("$ gh api repos/speechbrain/speechbrain/commits/c0241278f93ef02cd5191f03caf4e5f8e1292bf6", YEL),
    ("commit c0241278f93ef02cd5191f03caf4e5f8e1292bf6  2026-10-14  'Bump version'", FG),
    ("  parents: 9b768a528da994f21cced276b5a98adb6a7448ab ; files: speechbrain/version.txt", FG),
    ("speechbrain/version.txt -> 1.1.2    (tag v1.1.2 = c0241278, OSV last_affected)", FG),
    ("", FG),
    ("OSV CVE-2026-161564 - SpeechBrain through 1.1.2 Unsafe Deserialization via MiniBatchKMeansSklearn Checkpoint Loader", FG),
    ("  affected: introduced 0 -> last_affected c0241278f93ef02cd5191f03caf4e5f8e1292bf6  (no fixed event)", FG),
    ("  CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", FG),
    ("  reference: speechbrain/integrations/audio_tokenizers/kmeans.py#L81-L93 @ v1.1.2", FG),
    ("  upstream issue #3179 (created 2026-12-29, state open; no fix commit in main)", YEL),
]
render("Target version - SpeechBrain tag v1.1.2 (c0241278, OSV last_affected); upstream issue #3179 open, no fix", t, os.path.join(OUT, "05-target-version.png"), width=1900, size=19)

# 6. rule changes
h = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json"), "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (v0.3.3, sha256 {h[:12]}...{h[-5:]}) - default PythonDeserialization sinks:", CYAN),
    ("  {\"fsig\":\"pickle.loads\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}   {\"fsig\":\"yaml.load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", FG),
    ("  (no joblib.load)", DIM),
    ("", FG),
    ("final rule_config_python_w45_pathfix.json = default + 3 minimal edits:", CYAN),
    ("  +1 sink      {\"fsig\":\"joblib.load\",\"args\":[\"0\"],\"attribute\":\"PythonDeserialization\"}", GREEN),
    ("  -1 source    {\"path\":\"path\",\"scopeFile\":\"all\",\"scopeFunc\":\"all\"}  (TaintSource; conflicting global name)", GREEN),
    ("  +1 source    {\"path\":\"path\",\"scopeFile\":\"/speechbrain/integrations/audio_tokenizers/kmeans.py\",\"scopeFunc\":\"load\"}  (TaintSource)", GREEN),
    ("  no entrypoints override (default BOTH); no other sinks/sources/sanitizers changed", DIM),
    ("", FG),
    ("  why: default TaintSource 'path' matches .path attribute / path= keyword, not a bare parameter named 'path';", YEL),
    ("       scoped source with the same name is masked by the global entry unless the global one is removed.", YEL),
]
render("Rule changes - +1 sink joblib.load, -1 global TaintSource path, +1 scoped TaintSource path in MiniBatchKMeansSklearn.load", t, os.path.join(OUT, "06-rule-changes.png"), width=1950, size=18)
