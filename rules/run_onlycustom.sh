#!/usr/bin/env bash
set -u
SRC=/root/yasa-work/scan/flipped-aurora__gin-vue-admin-nday-CVE-2026-114492
OUT=/mnt/e/YASA/out/nday/gin-vue-admin-cve-2026-114492-onlycustom
mkdir -p "$OUT"
python3 - <<'PYEOF'
import json
cfg=json.load(open("/root/.yasa/engine/example-rule-config/rule_config_go.json"))
entry={
 "attribute":"HTTP",
 "filePath":"/server/api/v1/system/auto_code_plugin.go",
 "funcReceiverType":"AutoCodePluginApi",
 "functionName":"Remove"
}
cfg[0]["entrypoints"]=[entry]
json.dump(cfg, open("/tmp/rule_config_gva_onlycustom.json","w"), ensure_ascii=False)
print("wrote rule config")
PYEOF
/root/.yasa/engine/yasa-engine-linux-x64 --sourcePath "$SRC" --language golang --checkerPackIds taint-flow-golang-default --entrypointMode ONLY_CUSTOM --report "$OUT" --uastSDKPath /root/.yasa/engine/uast-deps --workerCount 0 --ruleConfigFile /tmp/rule_config_gva_onlycustom.json > "$OUT/run.log" 2>&1
echo "exit=$?"
tail -8 "$OUT/run.log"
ls -la "$OUT"
