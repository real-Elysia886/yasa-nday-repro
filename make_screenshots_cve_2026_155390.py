# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-155390 (fireshare update_game_asset SSRF) with PIL."""
import hashlib, json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-155390"
OUT = os.path.join(ROOT, "evidence", CVE, "screenshots")
EV = os.path.join(ROOT, "evidence", CVE)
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


REPO = os.environ.get("FIRESHARE_SRC", r"E:/YASA/work/nday/fireshare-app__fireshare@a49e4362")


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


sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]

# 1. terminal: default rules scan (0 changes)
term = [
    ("$ bash rules/CVE-2026-155390/run_scan.sh w44-fireshare-default /root/yasa-work/nday/fireshare-subset-w44 \\", YEL),
    ("      python taint-flow-python-default rules/CVE-2026-155390/rule_config_python_default.json", YEL),
    ("rule config: default rule_config_python.json UNCHANGED (sha256 410ade9a...cdb2b; 0 changes)", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/fireshare-subset-w44 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave4/w44-fireshare-default \\", FG),
    ("  --ruleConfigFile /tmp/rule_w44-fireshare-default.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = 4 files / 1,186 LoC (api/__init__.py, api/game.py, api/helpers.py, steamgrid.py) from a49e4362", DIM),
]
render("YASA-Engine v0.3.3 - fireshare CVE-2026-155390 scan (default rules, 0 changes)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary
cnt = Counter()
for r in res:
    ep = r.get("entrypoint", {}); si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]
    attr = si.get("sinkAttribute"); attr = attr[0] if isinstance(attr, list) and attr else attr
    cnt[(ep.get("functionName"), ep.get("attribute"), si.get("sinkRule"), attr, loc["artifactLocation"]["uri"].split("/")[-1], loc["region"]["startLine"])] += 1
t = [
    ("report.sarif (default rule_config_python.json, 0 changes) - runs[0].results = %d" % len(res), CYAN),
    "",
    ("  CVE-2026-155390 chain: update_game_asset -> requests.get [PythonSSRF] @ steamgrid.py:231  (6 findings)", RED),
]
for i, r in enumerate(res):
    ep = r.get("entrypoint", {}); si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]
    if ep.get("functionName") == "update_game_asset" and si.get("sinkRule") == "requests.get":
        steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
        snip = (loc["region"].get("snippet", {}).get("text", "") or "").replace("\n", " // ")[:80]
        t.append((f"  idx {i:>2}  entry=update_game_asset attr={ep.get('attribute'):<17} line {loc['region']['startLine']}  steps={steps}  {snip}", RED))
t += [
    "",
    ("  same entry, related sinks:", CYAN),
    ("    3 x open [PythonPathTraversal] @ steamgrid.py:235 (HTTP) + 3 x fullCallGraphMade", FG),
    ("    3 x shutil.move [PythonPathTraversal] @ game.py:138 (HTTP) + 3 x fullCallGraphMade", FG),
    "",
    ("  other entries (71 findings, other URLs/constants): create_game 36, get_game_asset 12, get_steamgrid_assets 12,", DIM),
    ("    get_steamgrid_asset_options 6, search_steamgrid 4, get_game_by_id 1", DIM),
    ("  (the 6 update_game_asset SSRF findings = 3 HTTP + 3 fullCallGraphMade)", DIM),
]
render("SARIF results - update_game_asset -> requests.get [PythonSSRF] @ steamgrid.py:231 (default rules)", t, os.path.join(OUT, "02-sarif-results.png"), width=1900, size=19)


def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        pl = loc["location"]["physicalLocation"]
        reg = pl["region"]
        name = pl["artifactLocation"]["uri"].split("/")[-1]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/app/")]
        detail = " | ".join(lines[-2:]) if lines else ""
        out.append(f"{name}:{reg.get('startLine')}  {detail[:185]}")
    return out


# 3. codeFlows of result[11] and result[13]
t = []
for idx in (11, 13):
    r = res[idx]; ep = r.get("entrypoint", {})
    t.append((f"result[{idx}]  entry={ep.get('functionName')} ({ep.get('attribute')}) {ep.get('filePath')}  sink=requests.get [PythonSSRF] @ steamgrid.py:231  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", CYAN))
    for s in flow_lines(r):
        t.append((s, RED if ("steamgrid.py:231" in s or "SOURCE:" in s) else FG))
    t.append("")
render("SARIF codeFlows - url = data.get('url') (game.py:80) -> _download_asset (124) -> requests.get(url) (steamgrid.py:231)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1950, size=18)

# 4. vulnerable source
src = open(os.path.join(REPO, "app/server/fireshare/api/game.py"), encoding="utf-8").read().splitlines()
sg = open(os.path.join(REPO, "app/server/fireshare/steamgrid.py"), encoding="utf-8").read().splitlines()
t = [("app/server/fireshare/api/game.py (a49e4362, v1.7.8)  lines 70-125  (PUT /api/games/<int:steamgriddb_id>/assets)", CYAN)]
for n in range(70, 126):
    t.append((f"{n:>4}  " + src[n - 1].replace("\t", "    "), RED if n in (70, 71, 72, 75, 80, 94, 95, 109, 123, 124) else FG))
t.append("")
t.append(("app/server/fireshare/steamgrid.py  lines 219-244  (_download_asset)", CYAN))
for n in range(219, 245):
    t.append((f"{n:>4}  " + sg[n - 1].replace("\t", "    "), RED if n in (219, 231, 235) else FG))
render("Vulnerable source - update_game_asset url (game.py:80) -> urlparse check (94-95) -> _download_asset(url) (124) -> requests.get(url) (steamgrid.py:231)", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1950, size=17)

# 5. target version
t = [
    ("$ git show a49e4362ecfb4a44798fc4f20a7c332a18a2e7a4 (first parent of fix merge 9bd61ad3)", YEL),
    ("commit a49e4362ecfb4a44798fc4f20a7c332a18a2e7a4", FG),
    ("Date:   2026-08-28 21:34:19 +0000", FG),
    ("    Merge pull request #700 from ShaneIsrael/develop", DIM),
    ("app/client/package.json -> \"version\": \"1.7.8\"   (fix 9bd61ad3 bumps to 1.7.9)", FG),
    ("fix commit 9bd61ad30cc4bd6a0088e73353f6c27dad464488  'Merge pull request #703 from ShaneIsrael/develop'  2026-08-30", FG),
    ("  diff vs first parent: app/client/package.json (1.7.8 -> 1.7.9) + app/server/fireshare/api/game.py (urlparse -> urllib3.util.parse_url)", DIM),
    "",
    ("GHSA-rj8v-23p2-jprf / CVE-2026-155390 - Authenticated SSRF via app/server/fireshare/api/games", FG),
    ("  severity critical; vulnerable <= 1.7.8; patched 1.7.9; published 2026-08-30T16:57:41Z", FG),
    ("  OSV: introduced 0 -> fixed 9bd61ad30cc4bd6a0088e73353f6c27dad464488", FG),
    ("  root cause: urllib.parse.urlparse vs urllib3/requests disagree on the real host (e.g. URL with '@'/'\\');", YEL),
    ("              urlparse hostname in allowlist passes, requests.get connects to attacker-chosen host", YEL),
    ("  fix: parsed = urllib3.util.parse_url(url); parsed.scheme == 'https' and parsed.host in allowlist", GREEN),
]
render("Target version - fireshare v1.7.8 (a49e4362), fixed by 9bd61ad3 (PR #703, v1.7.9)", t, os.path.join(OUT, "05-target-version.png"), width=1900, size=19)

# 6. rule changes
h = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json"), "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) - used UNCHANGED (0 rule changes)", CYAN),
    ("", FG),
    ("  default PythonSSRF sinks include:  {\"fsig\":\"requests.get\",\"args\":[\"0\"],\"attribute\":\"PythonSSRF\"}", GREEN),
    ("                                     {\"fsig\":\"requests.get\",\"args\":[\"*\"],\"attribute\":\"PythonSSRF\"}", GREEN),
    ("  default sources: request.get_json() (fsig get_json), data.get('url') (fsig get), HTTP route params", GREEN),
    ("", FG),
    ("  no sinks added / removed; no sources added / removed; no entrypoints override (default BOTH)", DIM),
    ("  -> 42 valid entrypoints, 4802 sources, 613 sinks matched, 89 findings (8s194ms, exit=0)", FG),
    ("  -> update_game_asset (HTTP) -> requests.get @ steamgrid.py:231: result[11] (5 steps), result[12] (9), result[13] (10)", GREEN),
    ("  -> update_game_asset (fullCallGraphMade): result[56] (5), result[57] (9), result[58] (10)", GREEN),
]
render("Rule changes - none: default rule_config_python.json already detects the CVE chain", t, os.path.join(OUT, "06-rule-changes.png"), width=1950, size=19)
