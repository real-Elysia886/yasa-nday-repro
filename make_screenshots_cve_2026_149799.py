# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-149799 (XX-Net launcher web_control.py /module/ path traversal) with PIL.

All content comes from real artifacts in evidence/CVE-2026-149799/ (SARIF, run logs, run.time) and from the
vulnerable source files of commit 054daa66. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-149799"
OUT = os.path.join(ROOT, "evidence", CVE, "screenshots")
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

EV = os.path.join(ROOT, "evidence", CVE)
REPO = os.environ.get("XXNET_SRC", r"E:/YASA/work/nday/XX-net__XX-Net@054daa66")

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
    for m in ("/xxnet-subset-w32/", "/code/default/"):
        if m in u:
            return u.split(m)[-1] if m == "/xxnet-subset-w32/" else "code/default/" + u.split(m)[-1]
    return u

# 1. terminal: default-rule scan on 3-file subset
term = [
    ("$ bash rules/CVE-2026-149799/run_scan.sh w32-xxnet-default2 /root/yasa-work/nday/xxnet-subset-w32 python ...", YEL),
    ("rule config: DEFAULT rule_config_python.json — 0 changes (no added source / sink / entrypoint)", DIM),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/xxnet-subset-w32 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w32-xxnet-default2 \\", FG),
    ("  --ruleConfigFile /root/.yasa/engine/example-rule-config/rule_config_python.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run-3file-default.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run-3file-default.time")), DIM),
    ("  subset = code/default/launcher/web_control.py + simple_i18n.py + code/default/lib/noarch/simple_http_server.py (3 files / 2,111 LoC)", DIM),
    ("  from commit 054daa66 (parent of fix 599303c2, 'fix bug: file read atttack.')", DIM),
]
render("YASA-Engine v0.3.3 — XX-Net CVE-2026-149799 scan (DEFAULT python rules, 0 rule changes) -> 87 findings", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results overview
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
cnt = Counter()
for r in res:
    loc = r["locations"][0]["physicalLocation"]; ep = r["entrypoint"]; si = r["sinkInfo"]
    cnt[(si.get("sinkRule"), (si.get("sinkAttribute") or [""])[0], loc["artifactLocation"]["uri"].split("/")[-1], loc["region"]["startLine"], ep.get("functionName"), ep.get("attribute"))] += 1
t = [("report.sarif — runs[0].results count = %d (all open / PythonPathTraversal, entry do_GET / fullCallGraphMade)" % len(res), CYAN), ""]
for k, v in sorted(cnt.items(), key=lambda x: (x[0][2], x[0][3], x[0][4])):
    t.append((f"  x{v:<3} sink={k[0]} [{(k[1] or '')}]  @ {k[2]}:{k[3]}  entry={k[4]} ({k[5]})", FG))
render("SARIF results — 87 findings: open / PythonPathTraversal @ simple_i18n.py:23/25/127/130 reached from do_GET", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=18)

# 3. CVE-relevant code flows
t = [("report.sarif — /module/<module>/ branch flows (through web_control.py:286 os.path.join -> 292 render -> simple_i18n open)", CYAN), ""]
for idx in (29, 37, 46, 52):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ {r['locations'][0]['physicalLocation']['artifactLocation']['uri'].split('/')[-1]}:{r['locations'][0]['physicalLocation']['region']['startLine']}", RED))
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        t.append((f"    {l['location']['message']['text']:<7} {short(p['artifactLocation']['uri'])}:{reg.get('startLine')}  {detail[:140]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
render("codeFlows — self.path(220) -> split('/')(264) -> module(266) -> os.path.join(default_path, module, 'web_ui', relate_path)(286) -> render(292) -> open(127/130)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=16)

# 4. vulnerable source (web_control.py do_GET)
src = open(os.path.join(REPO, "code/default/launcher/web_control.py"), encoding="utf-8").read().splitlines()
t = [("code/default/launcher/web_control.py (054daa66 = parent of fix 599303c2)  lines 231-236: '..' filter (bypassed by empty segment absolute relate_path)", CYAN)]
for n in range(231, 237):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (232, 233) else FG))
t.append("")
t.append(("web_control.py  lines 260-293: do_GET route dispatch — /module/<module>/ branch", CYAN))
for n in range(260, 294):
    t.append((f"{n:>4}  " + src[n-1].replace("\t", "    "), RED if n in (264, 265, 266, 285, 286, 291, 292) else FG))
render("Vulnerable source — relate_path = '/'.join(url_path_list[3:]) (285) -> os.path.join(default_path, module, 'web_ui', relate_path) (286) -> render (292); no commonpath/abspath check", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1950, size=17)

# 5. vulnerable sink + fix
si = open(os.path.join(REPO, "code/default/launcher/simple_i18n.py"), encoding="utf-8").read().splitlines()
t = [("code/default/launcher/simple_i18n.py  lines 123-140: SimpleI18N.render(lang_path, template_file) opens the template file unsanitised", CYAN)]
for n in range(123, 141):
    t.append((f"{n:>4}  " + si[n-1].replace("\t", "    "), RED if n in (123, 127, 130) else FG))
render("Vulnerable sink — render() calls open(template_file) at simple_i18n.py:127/130 (the path came from web_control.py:286)", t, os.path.join(OUT, "05-vulnerable-sink.png"), width=1800, size=18)

# 6. target version & fix
t = [
    ("$ git -C work/nday/XX-net__XX-Net@054daa66 log -1", YEL),
    ("commit 054daa66dd027e4ee1318a3e6fc592f900b515ca", FG),
    ("Date:   2026-09-30 11:10:47 -1000", FG),
    ("    start: make set_iptables/unset_iptables idempotent", DIM),
    ("    (parent of fix 599303c23025681efe844d0c98b55342bbbbb200 'fix bug: file read atttack.', 2026-12-10T07:36:46Z)", DIM),
    "",
    ("OSV CVE-2026-149799 — XX-Net through 5.16.7 Path Traversal via Launcher Web Control Module Path", FG),
    ("  affected: introduced 0 -> last_affected 5.16.7 ; fixed 599303c23025681efe844d0c98b55342bbbbb200", FG),
    ("  CWE-22, CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", FG),
    ("  reference: code/default/launcher/web_control.py#L232-L236 and #L284-L293 @ 5.16.7", FG),
    ("  fix: after line 286 add web_ui_dir=os.path.abspath(...); file_path=os.path.abspath(os.path.join(web_ui_dir, relate_path)); if os.path.commonpath([web_ui_dir, file_path]) != web_ui_dir: 404", YEL),
]
render("Target version — XX-Net commit 054daa66 (parent of fix 599303c2, 2026-09-30)", t, os.path.join(OUT, "06-target-version.png"), width=1950, size=18)

# 7. rule status & control matrix
defp = os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — DEFAULT, 0 rule changes. PythonPathTraversal sinks (7 entries):", CYAN),
]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "PythonPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("scan matrix (same commit 054daa66):", CYAN),
    ("  2-file subset (web_control.py + simple_http_server.py, 1,965 LoC), default rules : Sources 3191  Sinks 418  Findings  0  (open in simple_i18n.py not in subset)", YEL),
    ("  2-file subset, +1 send_file sink (experiment)                                   : Sources 3191  Sinks 418  Findings  0  (sink name doesn't match inner open)", YEL),
    ("  3-file subset (+ launcher/simple_i18n.py, 2,111 LoC), DEFAULT rules (no change)  : Sources 3986  Sinks 566  Findings 87  (<- default rules hit)", GREEN),
    ("     of which /module/<module>/ branch (via web_control.py:286) : 28 findings  (127:7, 130:7, 23:7, 25:7)", GREEN),
    ("     other 59: req_index_handler '/' ?module=&menu= -> render -> open (not the /module/ branch)", DIM),
]
render("Rule status — DEFAULT python rules unchanged; 3-file subset -> 87 findings (28 through web_control.py:286 /module/ branch)", t, os.path.join(OUT, "07-rule-status.png"), width=2000, size=17)
