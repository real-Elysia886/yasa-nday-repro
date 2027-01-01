# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-144324 (i18n-node object-form locale path traversal) with PIL.

All content comes from real artifacts in evidence/CVE-2026-144324/ (SARIF, run logs, run.time) and from the
vulnerable source file i18n.js of commit fcb07815. Pure static evidence; no exploit/payload is rendered.
"""
import hashlib, json, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-144324"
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
REPO = os.environ.get("I18N_SRC", r"E:/YASA/work/nday/mashpie__i18n-node@fcb07815")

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
    ("$ bash rules/CVE-2026-144324/run_scan.sh w34-i18n-final /root/yasa-work/nday/i18n-subset-w34 javascript ...", YEL),
    ("rule config: default rule_config_js.json + 1 scoped source phrase in i18nTranslate; -1 bare TaintSource file (name-collision artifact)", DIM),
    ("  + {\"path\":\"phrase\",\"scopeFile\":\"/i18n.js\",\"scopeFunc\":\"i18nTranslate\"}", GREEN),
    ("  - {\"path\":\"file\",\"scopeFile\":\"all\",\"scopeFunc\":\"all\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/i18n-subset-w34 \\", FG),
    ("  --language javascript --checkerPackIds taint-flow-javascript-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave3/w34-i18n-final \\", FG),
    ("  --ruleConfigFile /tmp/rule_w34-i18n-final.json", FG),
    "",
] + [("  " + l, FG) for l in overview_lines(os.path.join(EV, "run-final.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run-final.time")), DIM),
    ("  subset = i18n.js (1,404 lines) + index.js (11 lines) from commit fcb07815 (parent of fix 91c86d8b, v0.15.4)", DIM),
]
render("YASA-Engine v0.3.3 — i18n-node CVE-2026-144324 scan (default js rules + 1 scoped source phrase; -1 bare file source)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF results overview
sarif = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))
res = sarif["runs"][0]["results"]
t = [("report.sarif — runs[0].results count = %d (all entry i18nTranslationList / fullCallGraphMade; SOURCE = phrase param of i18nTranslate @ i18n.js:274)" % len(res), CYAN), ""]
for i, r in enumerate(res):
    si = r.get("sinkInfo", {}); loc = r["locations"][0]["physicalLocation"]; ep = r.get("entrypoint", {})
    steps = len(r["codeFlows"][0]["threadFlows"][0]["locations"])
    t.append((f"result[{i}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={si.get('sinkRule')} [{(si.get('sinkAttribute') or [''])[0]}]  i18n.js:{loc['region']['startLine']}  steps={steps}", RED if i in (0, 4, 14) else FG))
render("SARIF results — 29 findings: fs.readFileSync @ 1240 (14) + fs.writeFileSync @ 1302 (15), locale from object-form __({phrase, locale})", t, os.path.join(OUT, "02-sarif-results.png"), width=1850, size=18)

# 3. codeflows
t = [("report.sarif — results[0] (16 steps, fs.readFileSync@1240), results[4] (27 steps, fs.writeFileSync@1302), results[14] (11 steps, via translate 285 getLocaleFromObject)", CYAN), ""]
for idx in (0, 4, 14):
    r = res[idx]
    t.append((f"result[{idx}]  entry={r['entrypoint']['functionName']} ({r['entrypoint']['attribute']})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}]  @ i18n.js:{r['locations'][0]['physicalLocation']['region']['startLine']}  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", RED if idx == 0 else FG))
    for l in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        p = l["location"]["physicalLocation"]; reg = p["region"]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [x.strip() for x in txt.splitlines() if x.strip()]
        detail = " | ".join(lines[1:2])
        t.append((f"    {l['location']['message']['text']:<7} i18n.js:{reg.get('startLine')}  {detail[:140]}", RED if ("SOURCE:" in detail or "SINK:" in detail) else FG))
    t.append("")
render("codeFlows — phrase(274, SOURCE) -> translate(phrase.locale, phrase.phrase) 279 -> translate 950 -> read(locale) 972 -> getStorageFilePath 1237 -> fs.readFileSync 1240 / fs.writeFileSync 1302", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=2000, size=16)

# 4. vulnerable source i18n.js (__ / __n / translate / getStorageFilePath)
src = open(os.path.join(REPO, "i18n.js"), encoding="utf-8").read().splitlines()
def block(a, b, mark, color=RED):
    return [(f"{n:>4}  " + src[n-1].replace("\t", "    "), color if n in mark else FG) for n in range(a, b+1)]
t = [("i18n.js (fcb07815 = parent of fix 91c86d8b, v0.15.4)  lines 267-286: i18n.__ = i18nTranslate(phrase) object form", CYAN)]
t += block(267, 286, (267, 274, 276, 279, 285))
t.append("")
t.append(("i18n.js lines 351-359: i18n._ _l = i18nTranslationList(phrase) — calls i18n.__({ phrase: phrase, locale: l })", CYAN))
t += block(351, 359, (351, 355, 356))
render("Vulnerable source — i18n.__({phrase, locale}) object form: translate(phrase.locale, phrase.phrase) at 279; no locale sanitisation before getStorageFilePath", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1900, size=17)

t = [("i18n.js lines 949-973: translate(locale, singular, plural) — locale from the object form goes straight to read(locale)", CYAN)]
t += block(949, 973, (950, 966, 967, 971, 972))
render("translate() — locale (unsanitised) -> getFallback 967 -> read(locale) 972", t, os.path.join(OUT, "05-translate.png"), width=1900, size=18)

t = [("i18n.js lines 1235-1243: read(locale) -> getStorageFilePath(locale) -> fs.readFileSync(file)", CYAN)]
t += block(1235, 1243, (1235, 1237, 1240))
t.append("")
t.append(("i18n.js lines 1298-1306: write(locale) -> getStorageFilePath(locale) -> fs.writeFileSync(tmp, ...)", CYAN))
t += block(1298, 1306, (1300, 1301, 1302))
t.append("")
t.append(("i18n.js lines 1334-1352: getStorageFilePath(locale) — path.normalize(directory + pathsep + prefix + locale + ext), no rejection of traversal", CYAN))
t += block(1334, 1352, (1334, 1337, 1338, 1351))
render("Sink — read(): fs.readFileSync(file, 'utf-8') 1240 ; write(): fs.writeFileSync(tmp, ...) 1302 ; file = getStorageFilePath(locale) 1337", t, os.path.join(OUT, "06-sink-getStorageFilePath.png"), width=1900, size=16)

# 5. target version & fix
t = [
    ("$ git -C work/nday/mashpie__i18n-node@fcb07815 log -1", YEL),
    ("commit fcb07815d0290e39740e6c001009f0cb23350861  (package.json version 0.15.3)", FG),
    ("Date:   2025-10-30 15:45:38 +0100", FG),
    ("    version bump", DIM),
    ("    (parent of fix 91c86d8b50e42e3124d1430f30f1bec79234c645 'validate and normalize locale in getStorageFilePath', 2026-09-01T08:29:03Z)", DIM),
    "",
    ("OSV CVE-2026-144324 (GHSA-f8q4-qj8c-66wp) — i18n: Path traversal via object-form locale in i18n (__, __n, getStorageFilePath)", FG),
    ("  affected: introduced 0 -> fixed 91c86d8b50e42e3124d1430f30f1bec79234c645 ; also fixed e522e856 (tag v0.15.4)", FG),
    ("  CWE-22, CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L", FG),
    ("  fix (i18n.js getStorageFilePath): if (!/^[A-Za-z0-9_-]+$/.test(String(locale))) throw; + path.resolve(filepath).startsWith(path.resolve(directory) + path.sep) checks", YEL),
]
render("Target version — mashpie/i18n-node commit fcb07815 (parent of fix 91c86d8b, 2025-10-30; package 0.15.3)", t, os.path.join(OUT, "07-target-version.png"), width=1950, size=18)

# 6. rule changes & matrix
defp = os.path.join(ROOT, "rules", CVE, "rule_config_js_default.json")
defcfg = json.load(open(defp, encoding="utf-8"))[0]
h = hashlib.sha256(open(defp, "rb").read()).hexdigest()
t = [(f"rule_config_js.json (engine v0.3.3, sha256 {h[:12]}...{h[-5:]}) — default NodejsPathTraversal sinks:", CYAN)]
for x in defcfg["sinks"]["FuncCallTaintSink"]:
    if x.get("attribute") == "NodejsPathTraversal":
        t.append(("  " + json.dumps(x, ensure_ascii=False), FG))
t += [
    ("", FG),
    ("rule changes made to the copy (rules/CVE-2026-144324/):", CYAN),
    ("  + source {\"path\":\"phrase\",\"scopeFile\":\"/i18n.js\",\"scopeFunc\":\"i18nTranslate\"}   (object arg of i18n.__ = i18nTranslate(phrase); scoped)", GREEN),
    ("  - source {\"path\":\"file\",\"scopeFile\":\"all\",\"scopeFunc\":\"all\"}                    (bare name collides with local var `file` in read() -> 4 false positives)", GREEN),
    ("", FG),
    ("scan matrix (2 files / 1,417 LoC, commit fcb07815):", CYAN),
    ("  default rules (0 changes)                                    : Sources 139  Sinks 71  Findings  4  (all SOURCE = local `file` at 1239 logDebug, name-collision artifact; NOT CVE chain)", YEL),
    ("  remove bare source `file` only (no added source)            : Sources   3  Sinks 71  Findings  0", YEL),
    ("  +1 scoped source phrase (keep bare file)                    : Sources 141  Sinks 71  Findings 33  = 4 artifact + 29 real", GREEN),
    ("  +1 scoped source phrase -1 bare file (final)                : Sources   5  Sinks 71  Findings 29  (14 fs.readFileSync@1240 + 15 fs.writeFileSync@1302)", GREEN),
    ("  +scoped source locale in translate / in read (controls)     : Sources 139  Sinks 71  Findings  4  (no effect)", DIM),
    ("  ONLY_CUSTOM i18nTranslate                                    : Valid entrypoints 0 (i18n.__ not addressable as entry)", DIM),
]
render("Rule changes — default 4 findings are a bare-`file` name-collision artifact; -1 bare file +1 scoped phrase -> 29 findings (fs.readFileSync 1240 / fs.writeFileSync 1302)", t, os.path.join(OUT, "08-rule-changes.png"), width=2000, size=17)
