# -*- coding: utf-8 -*-
"""Render evidence screenshots for CVE-2026-93350 (Onyx Web Connector SSRF redirect bypass) with PIL."""
import hashlib, json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
CVE = "CVE-2026-93350"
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


REPO = os.environ.get("ONYX_SRC", r"E:/YASA/work/nday/onyx-dot-app__onyx@0663f13c")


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


# 1. terminal: final scan (default + 1 scoped source base_url)
term = [
    ("$ bash rules/CVE-2026-93350/run_scan.sh w43-onyx-scoped-baseurl /root/yasa-work/nday/onyx-subset-w43 \\", YEL),
    ("      python taint-flow-python-default rules/CVE-2026-93350/rule_config_python_w43_scoped_base_url.json", YEL),
    ("rule config: default rule_config_python.json + 1 scoped TaintSource (0 sinks changed):", DIM),
    ("  + {\"path\":\"base_url\",\"scopeFile\":\"/backend/onyx/connectors/web/connector.py\",\"scopeFunc\":\"__init__\"}", GREEN),
    ("exit=0", GREEN),
    "",
    ("/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath /root/yasa-work/nday/onyx-subset-w43 \\", FG),
    ("  --language python --checkerPackIds taint-flow-python-default --workerCount 0 \\", FG),
    ("  --report /mnt/e/YASA/out/nday/wave4/w43-onyx-scoped-baseurl \\", FG),
    ("  --ruleConfigFile /tmp/rule_w43-onyx-scoped-baseurl.json", FG),
    "",
] + [("  " + l.strip(), FG) for l in overview_lines(os.path.join(EV, "run.log"))] + [
    "",
    ("  " + elapsed_txt(os.path.join(EV, "run.time")), DIM),
    ("  subset = 6 files / 1,437 LoC (connectors/web/*.py + utils/{playwright_fetch,sitemap,web_content}.py) from 0663f13c", DIM),
]
render("YASA-Engine v0.3.3 - Onyx CVE-2026-93350 scan (default rules + 1 scoped source base_url)", term, os.path.join(OUT, "01-terminal-subset-run.png"))

# 2. SARIF summary
res = json.load(open(os.path.join(EV, "report.sarif"), encoding="utf-8"))["runs"][0]["results"]
c = Counter()
for r in res:
    locs = r["codeFlows"][0]["threadFlows"][0]["locations"]
    st = locs[0]["location"]["physicalLocation"]
    si = r["sinkInfo"]; loc = r["locations"][0]["physicalLocation"]
    c[(st["artifactLocation"]["uri"].split("/")[-1], st["region"]["startLine"], si["sinkRule"], loc["artifactLocation"]["uri"].split("/")[-1], loc["region"]["startLine"], r.get("entrypoint", {}).get("functionName"))] += 1
t = [
    ("report.sarif (default + 1 scoped source base_url) - runs[0].results = %d" % len(res), CYAN),
    ("report-default-rule.sarif (default rules, 0 changes) - runs[0].results = 36 (ALL pseudo: source = requests.get(...) / link.get(...) return)", YEL),
    "",
    ("  clean findings with SOURCE = connector.py:375 base_url (25):", CYAN),
]
for k, v in sorted(c.items(), key=lambda x: (x[0][0], x[0][1], x[0][3], x[0][4])):
    if k[0] == "connector.py" and k[1] == 375:
        t.append((f"  x{v}  entry={k[5]}  sink={k[2]} @ {k[3]}:{k[4]}", RED if k[2] == "requests.get" else DIM))
t += [
    "",
    ("  other findings (24): pseudo from default source 'get' (requests.get / link.get return values) + 3 open@322 are in the 25 above", DIM),
    ("  key CVE chains: result[10] (10 steps) base_url -> load_from_state -> _do_scrape -> requests.get @ connector.py:477", RED),
    ("                  result[13] (25 steps) includes 688 protected_url_check(initial_url) then 477;", RED),
    ("                  result[1] (7 steps) __init__ base_url -> 274 protected_url_check(sitemap_url) -> 279 requests.get", RED),
]
render("SARIF results - 25 findings sourced at WebConnector.__init__ base_url (connector.py:375); 22 x requests.get [PythonSSRF] + 3 open", t, os.path.join(OUT, "02-sarif-results.png"), width=1950, size=18)


def flow_lines(r):
    out = []
    for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]:
        pl = loc["location"]["physicalLocation"]; reg = pl["region"]
        name = pl["artifactLocation"]["uri"].split("/")[-1]
        txt = (reg.get("snippet", {}).get("text", "") or "").rstrip()
        lines = [l.strip() for l in txt.splitlines() if l.strip() and not l.strip().startswith("/backend/")]
        detail = " | ".join(lines[-2:]) if lines else ""
        out.append(f"{name}:{reg.get('startLine')}  {detail[:175]}")
    return out


# 3. codeFlows of result[10] and result[1]
t = []
for idx in (10, 1, 13):
    r = res[idx]; ep = r.get("entrypoint", {})
    loc = r["locations"][0]["physicalLocation"]
    t.append((f"result[{idx}]  entry={ep.get('functionName')} ({ep.get('attribute')})  sink={r['sinkInfo']['sinkRule']} [{(r['sinkInfo']['sinkAttribute'] or [''])[0]}] @ {loc['artifactLocation']['uri'].split('/')[-1]}:{loc['region']['startLine']}  steps={len(r['codeFlows'][0]['threadFlows'][0]['locations'])}", CYAN))
    for s in flow_lines(r):
        t.append((s, RED if ("SOURCE:" in s or "SINK:" in s or "protected_url_check" in s) else FG))
    t.append("")
render("SARIF codeFlows - base_url (375) -> load_from_state -> _do_scrape -> requests.get(initial_url) (477); __init__ -> protected_url_check -> requests.get(sitemap_url) (279)", t, os.path.join(OUT, "03-sarif-codeflows.png"), width=1950, size=17)

# 4. vulnerable source
c1 = open(os.path.join(REPO, "backend/onyx/connectors/web/connector.py"), encoding="utf-8").read().splitlines()
s1 = open(os.path.join(REPO, "backend/onyx/utils/sitemap.py"), encoding="utf-8").read().splitlines()
t = [("backend/onyx/connectors/web/connector.py (0663f13c)  lines 270-292  (extract_urls_from_sitemap: protected_url_check then requests.get)", CYAN)]
for n in range(270, 293):
    t.append((f"{n:>4}  " + c1[n - 1].replace("\t", "    "), RED if n in (270, 274, 279, 291) else FG))
t += ["", ("connector.py  lines 395-403  (__init__: SITEMAP -> extract_urls_from_sitemap(_ensure_valid_url(base_url)))", CYAN)]
for n in range(395, 404):
    t.append((f"{n:>4}  " + c1[n - 1].replace("\t", "    "), RED if n in (399, 400) else FG))
t += ["", ("connector.py  lines 455-480  (_do_scrape: requests.head allow_redirects=True; PDF branch requests.get(initial_url))", CYAN)]
for n in range(455, 481):
    if c1[n - 1].strip() == "":
        continue
    t.append((f"{n:>4}  " + c1[n - 1].replace("\t", "    "), RED if n in (457, 460, 477, 478) else FG))
t += ["", ("backend/onyx/utils/sitemap.py  lines 16-18, 31-33  (requests.get(robots_url) / requests.get(sitemap_url))", CYAN)]
for n in list(range(14, 19)) + list(range(29, 34)):
    t.append((f"{n:>4}  " + s1[n - 1].replace("\t", "    "), RED if n in (18, 33) else FG))
render("Vulnerable source - base_url -> extract_urls_from_sitemap (274 protected_url_check -> 279 requests.get) / _do_scrape (457 head, 477 get); redirects not re-validated", t, os.path.join(OUT, "04-vulnerable-source.png"), width=1950, size=16)

# 5. target version
t = [
    ("$ gh api repos/onyx-dot-app/onyx/commits/0663f13c0d365f7a1c66ee9df2e61d5266cfb9b2", YEL),
    ("commit 0663f13c0d365f7a1c66ee9df2e61d5266cfb9b2  2026-10-14T18:01:35Z", FG),
    ("    fix(permissions): honour source ACLs only on perm-synced connectors (#15990)", DIM),
    ("    parents: 811d96240c123d370f28feeff5407b7feb2180ef   (first parent of the fix commit 63549f86)", FG),
    ("fix 63549f860ab18db4db63928253114c6f2ab55951  2026-10-14T18:04:16Z", FG),
    ("    fix(connectors): validate outbound destinations and isolate browser credentials (#14832)  (merged 18:11:18Z)", FG),
    ("    files: connectors/web/connector.py, utils/playwright_fetch.py, utils/sitemap.py, canvas/gitlab/google_utils/highspot ...", DIM),
    ("    fix: requests.get -> ssrf_safe_get (re-validates every redirect hop); install_ssrf_guard for playwright", GREEN),
    ("OSV fixed: 63549f860ab18db4db63928253114c6f2ab55951 and 9915bdef51d4f83f8be2f47f51ae4ed4e754175b (v5.0.0)", FG),
    ("", FG),
    ("OSV CVE-2026-93350 - Onyx before 5.0.0 Server-Side Request Forgery via Web Connector Redirects", FG),
    ("  CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N", FG),
    ("  details: validates only the initial crawl URL; HEAD and PDF download requests in _do_scrape() follow redirects", FG),
    ("           without re-validating the destination; Playwright navigates to the redirect target before checking it", FG),
]
render("Target version - onyx-dot-app/onyx 0663f13c (parent of fix 63549f86, PR #14832, 2026-10-14)", t, os.path.join(OUT, "05-target-version.png"), width=1950, size=18)

# 6. rule changes
h = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_python_default.json"), "rb").read()).hexdigest()
hm = hashlib.sha256(open(os.path.join(ROOT, "rules", CVE, "rule_config_python_w43_scoped_base_url.json"), "rb").read()).hexdigest()
t = [
    (f"rule_config_python.json (v0.3.3, sha256 {h[:12]}...{h[-5:]}) - default PythonSSRF sinks include requests.get (args [0] and [*])", CYAN),
    ("default rules (0 changes): 36 findings, ALL pseudo (source = requests.get(...) / link.get(...) return matched by default source 'get')", YEL),
    ("", FG),
    (f"rule_config_python_w43_scoped_base_url.json (sha256 {hm[:12]}...{hm[-5:]}) = default + 1 scoped TaintSource:", CYAN),
    ("  + {\"path\":\"base_url\",\"scopeFile\":\"/backend/onyx/connectors/web/connector.py\",\"scopeFunc\":\"__init__\"}", GREEN),
    ("  no sinks added/removed; no entrypoints override (default BOTH); no other sources changed", DIM),
    ("", FG),
    ("  result: Sources 781 -> 865, Sinks matched 404 (unchanged), Valid entrypoints 15, Findings 36 -> 49", FG),
    ("  25 findings SOURCE = connector.py:375 base_url  (22 x requests.get/PythonSSRF: 477 x14, 33 x4, 18 x2, 279 x2; 3 x open@322 noise)", GREEN),
    ("  controls: scoped initial_url in _do_scrape -> 36 findings (no change); scoped sitemap_url -> 36 findings (5 re-sourced, not used)", DIM),
]
render("Rule changes - +1 scoped TaintSource base_url in WebConnector.__init__ (default requests.get sinks already present)", t, os.path.join(OUT, "06-rule-changes.png"), width=1950, size=18)
