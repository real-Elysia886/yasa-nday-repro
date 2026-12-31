# YASA N-day 复现：gin-vue-admin CVE-2026-114492（Go，路径穿越 → 任意目录删除）

> 按 `antgroup/YASA-Engine` issue [#57](https://github.com/antgroup/YASA-Engine/issues/57) 的《YASA漏洞复现实践》模板整理。
> 纯静态复现记录：仅使用 YASA 静态污点分析 + 源码核对，**不含**攻击载荷、利用脚本、动态测试或远程测试步骤。

| 项目 | 内容 |
|---|---|
| 原始编号 | CVE-2026-114492 |
| 漏洞公告 | https://github.com/flipped-aurora/gin-vue-admin/security/advisories/GHSA-mqv7-9mvf-h9fh · https://nvd.nist.gov/vuln/detail/CVE-2026-114492 |
| 目标项目 | [`flipped-aurora/gin-vue-admin`](https://github.com/flipped-aurora/gin-vue-admin)（Go + Vue 后台管理框架，25,195 stars） |
| 受影响版本 | `<= 2.9.2`（OSV `last_affected` = `a6882210a80bb27e3aa5dff0b4c21aa4afe8988a`，即 tag `v2.9.2-stable`，2026-07-14） |
| 漏洞类型 | CWE-22 路径穿越 → 任意目录递归删除（`os.RemoveAll`，需要后台管理员权限） |
| 问题位置 | `server/api/v1/system/auto_code_plugin.go:209-211`；`server/service/system/auto_code_plugin.go:370-383` |
| 复现结论 | **YASA-Engine v0.3.3 检出**：`GoPathTraversal` @ `os.RemoveAll`，`auto_code_plugin.go:374` 与 `:383` 两条告警，污点链连续无断点 |
| 认领评论 | https://github.com/antgroup/YASA-Engine/issues/57#issuecomment-8244314341 |

## 1. 漏洞背景

`POST /autoCode/removePlugin` 是 gin-vue-admin 自动代码模块的「删除插件」接口（`server/router/system/sys_auto_code.go:45`，位于需要 JWT + Casbin 的私有路由组）：

- `server/api/v1/system/auto_code_plugin.go:209-211`：`pluginName := c.Query("pluginName")` 直接来自查询参数，未经任何校验就传给 `autoCodePluginService.Remove(pluginName, pluginType)`；
- `server/service/system/auto_code_plugin.go:370-383`：`Remove` 里把 `pluginName` 直接拼进 `filepath.Join(global.GVA_CONFIG.AutoCode.Root, global.GVA_CONFIG.AutoCode.Web, "plugin", pluginName)`，再调用 `os.RemoveAll(webDir)`（374 行）；`pluginType` 为 `server`/`full` 时同理拼出 `serverDir` 并 `os.RemoveAll(serverDir)`（383 行）。

`pluginName` 一旦包含 `../`，`filepath.Join` 会把它规范化成插件目录之外的路径，`os.RemoveAll` 随即递归删除服务器进程可写的任意目录。OSV/NVD 描述（CNA: VulnCheck，CVSS 4.0 `AV:N/AC:L/AT:N/PR:H/UI:N/VI:H/VA:H`）与上述代码一致：已认证管理员可通过 `pluginName` 遍历序列删除任意可写目录。当前 `main` 分支（2026-12-31 核对）该逻辑仍未变化。

**漏洞原文（v2.9.2-stable）**

```go
// server/api/v1/system/auto_code_plugin.go:208-211
func (a *AutoCodePluginApi) Remove(c *gin.Context) {
	pluginName := c.Query("pluginName")
	pluginType := c.Query("pluginType")
	err := autoCodePluginService.Remove(pluginName, pluginType)
```

```go
// server/service/system/auto_code_plugin.go:370-383
func (s *autoCodePlugin) Remove(pluginName string, pluginType string) (err error) {
	// 1. 删除前端代码
	if pluginType == "web" || pluginType == "full" {
		webDir := filepath.Join(global.GVA_CONFIG.AutoCode.Root, global.GVA_CONFIG.AutoCode.Web, "plugin", pluginName)
		err = os.RemoveAll(webDir)
		...
	}
	// 2. 删除后端代码
	if pluginType == "server" || pluginType == "full" {
		serverDir := filepath.Join(global.GVA_CONFIG.AutoCode.Root, global.GVA_CONFIG.AutoCode.Server, "plugin", pluginName)
		err = os.RemoveAll(serverDir)
```

![vulnerable source](evidence/CVE-2026-114492/screenshots/04-vulnerable-source.png)

## 2. 复现步骤

### 2.1 YASA 环境

- WSL2 Ubuntu 24.04；YASA-Engine **v0.3.3**（`yasa-engine-linux-x64`，`~/.yasa/engine/yasa-engine-linux-x64`，`--uastSDKPath ~/.yasa/engine/uast-deps` 含 `uast4go`）
- 规则包：`taint-flow-golang-default`（`--language golang`）
- RuleConfig：`resource/example-rule-config/rule_config_go.json`，**未改 source / sink / sanitizer**，只增加 1 个 `entrypoints` 条目（见 2.3）

### 2.2 获取受影响源码

```bash
git clone --depth 1 --branch v2.9.2-stable https://github.com/flipped-aurora/gin-vue-admin.git
# 核对版本
git -C gin-vue-admin log -1   # a6882210a80bb27e3aa5dff0b4c21aa4afe8988a  2026-07-14 15:56:15 +0800
git -C gin-vue-admin tag --points-at HEAD   # v2.9.2-stable
```

![target version](evidence/CVE-2026-114492/screenshots/05-target-version.png)

### 2.3 为什么用 `--entrypointMode ONLY_CUSTOM` 定向入口

gin-vue-admin 整仓用默认 `rule_config_go.json` 全入口扫描（500 个入口上限、`--workerCount 0`）时，本机 WSL 7.8 GB 内存下 `symbolInterpret` 跑到 `(234/500)` 即超过 30 分钟超时被杀、**未写出 SARIF**（日志见 `evidence/CVE-2026-114492/full-default-scan-timeout.log`）；其中 `auto_code_plugin.Remove`（第 194/500 个入口）在超时前已报出 11 条 findings，说明该路径可达，只是整仓入口太多跑不完。

因此仿照 #57 中已有的 ONLY_CUSTOM 做法（Calibre-Web 的 `ajax_config`、1Panel 的 ONLY_CUSTOM），**不改任何 source/sink**，只在规则文件追加 `entrypoints` 点名公告里的 handler：

```json
"entrypoints": [
  {"attribute": "HTTP", "filePath": "/server/api/v1/system/auto_code_plugin.go", "funcReceiverType": "AutoCodePluginApi", "functionName": "Remove"}
]
```

完整规则文件见 [`rules/rule_config_gva_onlycustom.json`](rules/rule_config_gva_onlycustom.json)，其余内容与自带 `rule_config_go.json` 完全一致。

### 2.4 执行命令

```bash
bash rules/run_onlycustom.sh
# 等价于：
/root/.yasa/engine/yasa-engine-linux-x64 \
  --sourcePath /root/yasa-work/scan/flipped-aurora__gin-vue-admin-nday-CVE-2026-114492 \
  --language golang --checkerPackIds taint-flow-golang-default \
  --entrypointMode ONLY_CUSTOM \
  --report <out> --uastSDKPath /root/.yasa/engine/uast-deps --workerCount 0 \
  --ruleConfigFile /tmp/rule_config_gva_onlycustom.json
```

运行输出：`exit=0`，**6.1 秒**（`Total time 6s118ms`），`Files analyzed 412 / Lines of code 46,425 / Sources marked 132 / Sinks matched 104 / Valid entrypoints 1 / Findings 13`。

![terminal](evidence/CVE-2026-114492/screenshots/01-terminal-onlycustom-run.png)

## 3. 分析过程

### 3.1 YASA 检测结果解读

`report.sarif` 共 13 条结果（原文件：[`evidence/CVE-2026-114492/report.sarif`](evidence/CVE-2026-114492/report.sarif)，完整引擎日志：[`run.log`](evidence/CVE-2026-114492/run.log)，引擎统计：[`scan_summary.json`](evidence/CVE-2026-114492/scan_summary.json)）。其中 **前 2 条正是本 CVE**：

| # | sink 规则 | 类别 | sink 位置 |
|---|---|---|---|
| 1 | `RemoveAll` | `GoPathTraversal` | `server/service/system/auto_code_plugin.go:374` |
| 2 | `RemoveAll` | `GoPathTraversal` | `server/service/system/auto_code_plugin.go:383` |
| 3–13 | `Where` / `Find` / `First` | `GoSqlInjection` | `auto_code_plugin.go:399/418/431/446`、`sys_dictionary.go:40/53`（同一 handler 里 `pluginName` 流入菜单名查询的同源流，**不属本 CVE**） |

![sarif results](evidence/CVE-2026-114492/screenshots/02-sarif-results.png)

### 3.2 关键证据链（SARIF `codeFlows` 原样摘录）

**result[0]**（sink `os.RemoveAll` @ `auto_code_plugin.go:374`）：

```
209  server/api/v1/system/auto_code_plugin.go    c.Query("pluginName")     ← SOURCE（Gin source: c.Query）
209  server/api/v1/system/auto_code_plugin.go    pluginName
211  server/api/v1/system/auto_code_plugin.go    Remove                    ← autoCodePluginService.Remove(pluginName, pluginType)
370  server/service/system/auto_code_plugin.go   pluginName                ← ARG PASS 到 Remove 形参
373  server/service/system/auto_code_plugin.go   webDir                    ← filepath.Join(..., "plugin", pluginName)
374  server/service/system/auto_code_plugin.go   os.RemoveAll              ← SINK
```

**result[1]**（sink `os.RemoveAll` @ `auto_code_plugin.go:383`）：

```
209  … c.Query("pluginName") → 209 pluginName → 211 Remove → 370 pluginName → 373 webDir → 374 err → 382 serverDir → 383 os.RemoveAll
```

![sarif codeflows](evidence/CVE-2026-114492/screenshots/03-sarif-codeflows.png)

### 3.3 误报排除

- **入口**：Gin 入口采集器把 `InitAutoCodeRouter` 里的 `autoCodeRouter.POST("removePlugin", autoCodePluginApi.Remove)` 识别为 HTTP 入口（`attribute=HTTP, functionName=Remove`）；本次用 `entrypoints` 显式点名后 `Valid entrypoints 1`。
- **source**：`c.Query("pluginName")` 是规则里已有的 Gin source（`FuncCallReturnValueTaintSource`，`calleeType:*gin.Context`, `fsig:Query`, `values:["0"]`）。
- **无净化**：从 `c.Query("pluginName")` 到 `os.RemoveAll` 的路径上没有 `strings.Contains(.., "..")`、`filepath.Base`、`filepath.Clean`、白名单或 `..` 检查（人工核对 v2.9.2-stable 全文与 `main` 2026-12-31）。`filepath.Join` 本身只做路径拼接/清理，不阻止 `..` 逃逸。
- 同一入口下 11 条 `GoSqlInjection` 是 `pluginName` 流入 `Menu` 名称查询造成的同源流（`Where`/`Find`/`First`），与 CVE 描述无关，已排除；删掉它们后剩下 2 条 `GoPathTraversal` 正是 `:374` 与 `:383`。
- 结果可复现：同一输入连跑两次，`report.sarif` 逐字节一致（见 `evidence/CVE-2026-114492/report.sarif` 与 `scan_summary.json` 的 `scanStartTime`）。

## 4. 复现结果

- **YASA 检出**：`GoPathTraversal` / `RemoveAll` @ `server/service/system/auto_code_plugin.go:374`、`:383`，入口 `auto_code_plugin.Remove`（HTTP）。
- **关键证据**：[`report.sarif`](evidence/CVE-2026-114492/report.sarif)（13 results，2 条为 RemoveAll 的完整 codeFlows）、[`run.log`](evidence/CVE-2026-114492/run.log)、[`scan_summary.json`](evidence/CVE-2026-114492/scan_summary.json)、[`full-default-scan-timeout.log`](evidence/CVE-2026-114492/full-default-scan-timeout.log)（整仓默认扫描超时日志）。
- **截图**：见上文 5 张（[screenshots 目录](evidence/CVE-2026-114492/screenshots/)）。
- **合规声明**：只做 YASA 静态分析与源码核对，未做动态测试、未构造/执行 payload、未对线上实例发起请求。

## 5. 经验总结

1. **大型 Gin 项目整仓扫描跑不完时**：默认规则文件 + `--entrypointMode ONLY_CUSTOM` 点名公告 handler，可以在**不改 source/sink** 的前提下几秒内完成复现（与社区已有 Calibre-Web / 1Panel 一致），报告里保留整仓超时日志说明动机即可。
2. **`os.RemoveAll` 由 `GoPathTraversal` 覆盖**：`rule_config_go.json` 的 `GoPathTraversal` 把 `os.RemoveAll`/`os.Remove` 等列为 sink（`args:["*"]`）；本例污点链 6 跳内跨了 `api → service` 两个包，YASA 的 Go 跨文件参数传递（`ARG PASS`）能正确接上。
3. **同源噪声**：`pluginName` 同一来源还会流入 GORM `Where`/`Find`，产生 11 条 `GoSqlInjection`；看报告时按 sink 规则分组、只取与公告同 sink 的告警即可。

## 6. 改进建议（供 YASA 参考）

- `rule_config_go.json` 中 `GoPathTraversal` 的 `os.RemoveAll`/`os.Remove`/`os.OpenFile` 目前是 `args:["*"]`，可收窄为对路径参数（`args:["0"]`）以减少无关参数误报。
- 对「整仓入口数 > 数百」的 Go Gin 项目，建议引擎支持入口数上限以外的按路由前缀/文件过滤，避免 500 入口全量跑时超时无 SARIF 可落盘。

## 7. 复现文件清单

```
README.md                                  本报告
rules/rule_config_gva_onlycustom.json      复现用规则文件（仅追加 entrypoints）
rules/run_onlycustom.sh                    复现脚本
evidence/CVE-2026-114492/report.sarif                  YASA 输出的 SARIF（13 results）
evidence/CVE-2026-114492/run.log                       YASA 完整运行日志（含 Analysis Overview）
evidence/CVE-2026-114492/scan_summary.json             引擎统计（findingCount 13、entryPointCount 1）
evidence/CVE-2026-114492/full-default-scan-timeout.log 整仓默认扫描超时日志
evidence/CVE-2026-114492/screenshots/*.png             5 张截图
```

> 认领评论：`real-Elysia886 + go + CVE-2026-114492` — https://github.com/antgroup/YASA-Engine/issues/57#issuecomment-8244314341
