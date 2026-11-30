# OpenGuard 持续竞品调研与产品迭代日志 (Product Research Log)

本日志由 OpenGuard 每小时持续产品调研与迭代流程自动维护，记录每轮对标同类开源/商业产品的核心发现、差距分析与实际落地的产品改进，确保“集他人之所长、补己之短”持续闭环、不重复造轮子。

---

## Round #1 — 2026-11-21 20:30–20:55 (对应发布版本 `v1.2.0`)

### 本轮重点对标产品
- **OpenSSF Scorecard / Zizmor**（CI/CD 供应链安全、Actions 40 位 SHA 锁定、`GITHUB_TOKEN` 最小权限）
- **Socket.dev**（函数级可达性降噪、AI 幻觉包 Slopsquatting 防护、AI Coding Agent 防线）
- **Trivy / OSV-Scanner**（现代锁文件解析、CycloneDX VEX 可利用性声明、Dockerfile 静态安全）
- **Semgrep / Gitleaks / Snyk**（Diff-Aware PR 增量扫描、Baseline 存量债豁免、PR 评审评论、漏洞依赖自动升级、`.pre-commit-hooks.yaml`）

### 核心发现与已落地改进 (`v1.2.0`)
1. 新增 `CIWorkflowScanner`（`OG-CI-001`–`OG-CI-006`），并将 OpenGuard 自身 `.github/workflows/openguard.yml` 加固为全 40 位 SHA 锁定 + 最小权限 + GitHub Code Scanning SARIF 上传。
2. 升级 `ReachabilityAnalyzer` 至 **Call-Graph 函数调用级可达性**（`call_reachable` / `import_only` / `unreachable`），自动在 CycloneDX 1.5 输出 VEX `analysis` 区块（`exploitable` / `in_triage` / `not_affected` + `code_not_reachable`），并修复 SARIF 漏洞定位及评分引擎不可达降权。
3. 新增 `uv.lock`、`poetry.lock`、`yarn.lock`、`pnpm-lock.yaml` 解析器、`DockerfileScanner`（`OG-DOCKER-001`–`OG-DOCKER-005`）及 Go SAST 规则（`OG-SAST-GO-001`–`003`）。
4. 新增 `--diff <base_ref>` 增量扫描、`openguard baseline create` / `--baseline` 基线机制、`--format pr-comment` 及全文件 AST 上下文修复的 `--staged` 扫描。
5. 新增 `openguard autofix --deps` 安全依赖自动升级（`requirements*.txt` / `pyproject.toml` / `package.json`）。
6. 新增零依赖 JSON-RPC 2.0 MCP Server（`openguard mcp`，暴露 4 个面向 AI 编程助手的安全工具）与 `.pre-commit-hooks.yaml`。

### 验证结果
- 全量单元测试：**72 / 72 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

### 下一轮候选调研方向（待每小时逐步深化）
- ~~**TruffleHog v3 / Kingfisher / GitGuardian**：离线凭据格式校验~~（已在 Round #2 落地 GitHub/npm CRC32 校验与 GitLab Routable Token 适配）
- ~~**AI Agent / LLM 供应链安全（2026 新赛道）**：Rules-File Backdoor / 隐蔽 Unicode / MCP 配置投毒检测~~（已在 Round #2 落地 `AIConfigSecurityScanner`）
- ~~**SLSA / Sigstore / Cosign / GitHub Artifact Attestations**：构建来源证明（Provenance）、SBOM 完整性签名校验与发布产物防篡改检查~~（已在 Round #4 落地 `slsa_provenance.py` 与 `openguard attest generate|verify`）
- ~~**OSV-SCALIBR / Syft / Grype**：更多生态（`go.sum`、`Gemfile.lock`、`composer.lock`、`.NET *.csproj`、GitHub Actions `uses` 纳入 SBOM 组件图）~~（已在 Round #3 落地 10 生态 SBOM 扩展）
- ~~**SonarQube / CodeQL / Bandit / Semgrep Taint**：Python/JS 跨语句污点传播（Taint Tracking，区分常量字符串与外部用户输入，进一步压低 SAST 误报）~~（已在 Round #4 落地 `PythonTaintAnalyzer`）
- ~~**Web 工作台产品体验对标（Socket / Snyk / Dependency-Track）**：前端实时展示 Call-Graph 可达性徽章、VEX 状态筛选、CI/Dockerfile/AI-Config 分类视图与依赖一键升级面板~~（已在 Round #3 落地）
- **下一阶段新候选方向**：
  - ~~**EPSS / CISA KEV 真实利用优先级（对标 Dependency-Track / Wiz / Grype）**~~（已在 Round #5 落地 KEV/EPSS 情报库与 P0–P3 风险分级矩阵）
  - ~~**IaC 云原生配置审计（对标 Checkov / Trivy Misconfig / Terrascan）**~~（已在 Round #5 落地 `IaCScanner`：`docker-compose` / Kubernetes / Terraform）
  - ~~**Custom YAML Rule Engine（对标 Semgrep / Gitleaks 自定义规则包）**~~（已在 Round #6 落地 `PolicyEngine`）
  - ~~**Dependency License & Supply-Chain Policy Engine（对标 OPA / FOSSA / Socket Policy）**~~（已在 Round #6 落地 `policy.denied_licenses` / `allowed_licenses` / `denied_packages`）
  - ~~**HTML / PDF 报告同步升级**~~（已在 Round #6 落地 Quality Gate 门禁表与 P0–P3 KEV/EPSS/可达性徽章）
- **下一阶段新候选方向（v1.3.0 规划）**：
  - ~~**OpenSSF Scorecard / Supply-Chain 仓库健康度体检扩展**~~（已在 Round #7 落地锁文件防篡改/降级守卫 + `.github/dependabot.yml` + `.github/CODEOWNERS`）
  - ~~**多进程/线程池并发扫描加速**~~（已在 Round #7 落地 `ThreadPoolExecutor` 自适应并发扫描）
  - ~~**版本发布整理 (`v1.3.0`)**~~（已在 Round #7 打标发布 `v1.3.0`）
- **v1.4.0 下一阶段候选调研方向**：
  - **GitHub / GitLab / Gitee 真实开源仓库压测与误报微调**：在真实开源项目上批量实测 OpenGuard v1.3+，收集边缘语法/误报案例反哺规则精度；
  - ~~**JavaScript / TypeScript 跨语句污点分析（对标 Semgrep JS / CodeQL）**~~（已在 Round #8 落地 `JSTaintAnalyzer`：`OG-TAINT-JS-001`–`005`）
  - ~~**增量文件哈希缓存（对标 Ruff `.ruff_cache` / ESLint `--cache` / Semgrep）**~~（已在 Round #8 落地 `IncrementalScanCache` + `--cache`）
  - ~~**Rust / Java / C++ SAST 扩展（对标 CodeQL / SpotBugs / Cppcheck / Clippy）**~~（已在 Round #9 落地 7 语言 SAST 覆盖）
  - ~~**组织级批量多仓组合审计与 JSONL 流式输出（对标 Snyk Org / Dependency-Track Portfolio）**~~（已在 Round #9 落地 `PortfolioAuditor` 与 `openguard batch`）
  - ~~**SBOM Diff / 依赖变更漂移对比（对标 Syft / CycloneDX CLI / Dependency Review Action）**~~（已在 Round #10 落地 `sbom_tools.py`、`openguard sbom-diff` 与 NTIA `openguard sbom-score`）
  - ~~**跨生态 OSV 离线漏洞库扩容（2025–2026 高频新 CVE）**~~（已在 Round #10 补充 React RSC、Next.js、Brotli HTTP2Shell、Axios 2025–2026 高危 CVE 与 KEV/EPSS 数据）
  - **GitHub / GitLab 真实热门开源项目批量实测与误报压测（对标工业界精度基准）**：利用 `openguard batch` 与 `sbom-score` 实测典型开源项目结构，并强化 `docs/ARCHITECTURE.md` 与 `docs/INSTALLATION_AND_USAGE.md` 同步覆盖 `v1.3+` 全新能力；
  - **OpenGuard Doctor 自检诊断命令 (`openguard doctor`) & Shell 自动补全 / 交互式配置向导 (`openguard init`)**（对标 `brew doctor` / `ruff` / `snyk` 开发者体验 DX 最佳实践）。

---

## Round #2 — 2026-11-21 21:28–21:33

### 本轮重点对标产品与行业威胁
- **Pillar Security / Johann Rehberger `aid` / OWASP MCP Top 10 / Invariant Labs `mcp-scan`**：2025–2026 爆发的 **Rules-File Backdoor**、**Unicode Tags (`U+E0000–U+E007F`) 不可见隐写（ASCII Smuggling）**、**Trojan Source 双向控制符（CVE-2021-42574）** 以及 **MCP STDIO 配置投毒 / Rug-Pull 攻击**。
- **GitGuardian / TruffleHog / GitHub Secret Scanning**：基于 **CRC32 + Base62 离线密码学校验和** 消除非生产测试/文档中的伪造 `ghp_`/`gho_`/`npm_` 误报，以及修复现代多段式 **GitLab Routable Token**（含 `.01.` 分隔段）正则截断痛点。

### 核心发现与已落地改进
1. **新增 `AIConfigSecurityScanner`（`openguard/scanners/ai_config_scanner.py`）**，集成至 `OpenGuardAuditor.audit` 与 `audit_snippet`：
   - `OG-AI-001` (CRITICAL, CWE-94)：检测不可见 Unicode Tag Block (`U+E0000–U+E007F`) 隐写，并自动解码输出隐藏 ASCII 载荷预览；
   - `OG-AI-002` (HIGH, CWE-1007)：检测 Trojan Source 双向文本控制符（`U+202A–U+202E`、`U+2066–U+2069` 等）及 AI 规则文件中的高密度零宽字符簇；
   - `OG-AI-003` (HIGH, CWE-77)：检测 `.cursorrules`、`.cursor/rules/*`、`CLAUDE.md`、`AGENTS.md`、`GEMINI.md`、`copilot-instructions.md` 中的隐蔽覆盖指令与 `.env`/`~/.ssh` 外联窃取提示词；
   - `OG-AI-004` (CRITICAL/HIGH/MEDIUM, CWE-78/829/798)：检测 `.mcp.json` / `mcp.json` / `claude_desktop_config.json` 中的危险 Shell/管道命令执行、未锁定版本的 `npx -y` / `uvx` Rug-Pull 风险及 `env` 明文凭据硬编码。
2. **离线密码学 CRC32 校验与多段式 GitLab Token 适配（`openguard/scanners/secret_rules.py` + `secret_scanner.py`）**：
   - 实现 `validate_github_token_crc32`（`zlib.crc32` + 6 位 Base62 校验），挂载至 `OG-SEC-018`（GitHub PAT）、`OG-SEC-020`（GitHub OAuth/App）与 `OG-SEC-024`（npm Token）：校验通过直接提升置信度至 `>=0.96` 并标记 `verified_crc32_checksum`；非生产测试/文档中未通过 CRC32 的伪造 Token 自动降权过滤；
   - 扩展 `OG-SEC-021` 支持 GitLab 17+ 多段式 Routable Token（`glpat-<payload>.<ver>.<crc>`），避免在 `.` 处截断。

### 验证结果
- 新增单元测试文件 `tests/test_v12_ai_and_checksum.py`（6 项核心测试），全量单测增至 **78 / 78 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**（63 文件 / 13024 行，0 告警）。

---

## Round #3 — 2026-11-21 22:28–22:34

### 本轮重点对标产品
- **Anchore Syft / Google OSV-SCALIBR**：将 GitHub Actions 工作流第三方 `uses` 纳入标准 SBOM（`pkg:githubactions/owner/repo@ref`），并扩展多语言精确锁文件解析覆盖面（`go.sum`、`Gemfile.lock`、`composer.lock`、`.NET *.csproj`）。
- **Dependency-Track / Socket.dev / Snyk Web UX**：在 Web 工作台突出“上下文可利用性（VEX + Call-Graph Reachability）”以消除告警疲劳，并提供最小破坏性依赖安全升级 Diff 预览与一键 PR 评论导出。

### 核心发现与已落地改进
1. **10 生态 SBOM 扩展（`openguard/scanners/dependency_parser.py`）**：
   - 新增 **GitHub Actions (`pkg:githubactions`)**、**RubyGems (`Gemfile.lock` / `pkg:gem`)**、**.NET NuGet (`*.csproj` / `pkg:nuget`)**、**Go `go.sum`** 与 **PHP `composer.lock`（含 SPDX 许可证与传递边）** 解析器，生态支持由 7 个扩展至 **10 个**；
   - 顺带加固 `openguard/scanners/vuln_scanner.py` 中 `httpx.Client` 在 Windows `NO_PROXY=[::1]` 环境变量下的容错回退（`trust_env=False`）。
2. **Web 工作台与 API 全功能对齐（`openguard/web/app.py`、`openguard/web/static/index.html`、`app.js`）**：
   - 漏洞溯源面板升级为 **3 级 Call-Graph 可达性 + VEX 状态徽章**（`CALL REACHABLE · VEX: exploitable` / `IMPORT ONLY · VEX: in_triage` / `UNREACHABLE · VEX: not_affected`）并直指真实调用行或依赖清单；
   - 问题溯源视图新增 **`CI / 容器 / AI 安全`** 独立筛选标签，清晰区分 `OG-CI-*`、`OG-DOCKER-*`、`OG-AI-*` 与常规 SAST；
   - AutoFix API 与前端面板新增 **`fix_deps`（一键漏洞依赖最小安全升级 Diff 预览/应用）**；导出菜单新增 **`PR / MR 评审评论 Markdown`**；实时检测台新增 Go 与 `.cursorrules` 场景选项。

### 验证结果
- 新增单元测试 `tests/test_v13_ecosystems_and_web_ux.py` 并通过 `node --check openguard/web/static/app.js` 语法检查，全量单测增至 **80 / 80 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**（63 文件 / 13279 行，0 告警）。

---

## Round #4 — 2026-11-21 23:28–23:34

### 本轮重点对标产品
- **Semgrep Taint Mode / CodeQL / Bandit**：函数内跨语句污点传播（Intraprocedural Dataflow Taint Tracking），通过 `Sources -> Propagators -> Sanitizers -> Sinks` 精准捕获跨变量拼接的 SQL 注入、命令注入、SSRF 与目录穿越，同时自动识别 `int()`/`shlex.quote()`/`os.path.basename()`/`is_relative_to()` 等净化器压低误报。
- **SLSA v1.0 / in-toto Statement v1 / Sigstore / OpenSSF Scorecard**：将“供应链成分（SBOM）”延伸至“构建来源与产物防篡改证明（Provenance Attestation）”，通过 SHA-256 密码学摘要绑定清单文件、Git Commit 与解析后的 10 生态依赖图。

### 核心发现与已落地改进
1. **Python 跨语句 AST 污点传播引擎（`openguard/scanners/taint_analyzer.py`，接入 `CodeSecurityScanner`）**：
   - 支持追踪 `request.args/form/json/values/cookies/headers`、`input()`、`sys.argv` 等外部不可信源经变量赋值、f-string、字符串拼接与 `os.path.join` 传播至 4 大高危汇点：
     - `OG-TAINT-PY-001` (CRITICAL, CWE-89)：跨语句 SQL 注入；
     - `OG-TAINT-PY-002` (CRITICAL, CWE-78)：跨语句 OS 命令注入；
     - `OG-TAINT-PY-003` (HIGH, CWE-918)：服务端请求伪造（SSRF）；
     - `OG-TAINT-PY-004` (HIGH, CWE-22)：目录穿越 / 任意文件访问；
   - 内置 12+ 常见净化器（`int`/`float`/`shlex.quote`/`os.path.basename`/`Path.name`/`html.escape`/`is_relative_to`/`sanitize_*`）自动消除安全代码误报。
2. **SLSA v1.0 / in-toto 供应链证明与防篡改校验（`openguard/reporters/slsa_provenance.py`）**：
   - 新增 `--format slsa`（同步纳入 `--format all` 与 Web `/api/export/{scan_id}/slsa`），输出符合 `https://in-toto.io/Statement/v1` 与 `https://slsa.dev/provenance/v1` 规范的 JSON 证明，内置所有清单文件 SHA-256 摘要、Git Commit 与 SBOM `resolvedDependencies`；
   - 新增 CLI 命令 `openguard attest generate|verify`，可离线核验清单文件是否被篡改（Digest Mismatch 检测）。

### 验证结果
- 新增 `tests/test_v14_taint_and_slsa.py`，更新 `test_export_report_all_formats_to_disk`（9 类导出产物），全量单测增至 **83 / 83 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #5 — 2026-11-22 00:28–00:34

### 本轮重点对标产品
- **OWASP Dependency-Track / Anchore Grype / Wiz（基于真实利用风险的 RBVM 分级）**：突破纯 CVSS 静态分数的告警疲劳，融合 **CISA KEV（已知在野利用漏洞）**、**EPSS（30 天在野利用概率）** 与 **源码函数级可达性**，将漏洞自动划分为 `P0`–`P3` 四个处置梯队（最高可压降 90% 无效整改排期）。
- **Checkov / Trivy `trivy config`（云原生 IaC 误配置审计）**：一站式静态审计 `docker-compose.yml`、Kubernetes 工作负载清单与 Terraform HCL，拦截特权容器、宿主机 `docker.sock` 挂载、公网 `0.0.0.0/0` 暴露与未加密存储。

### 核心发现与已落地改进
1. **CISA KEV & EPSS 风险优先级矩阵（`models.py` + `vuln_scanner.py` + `reachability_analyzer.py` + CycloneDX / PR Comment / Web UI）**：
   - 在 `VulnerabilityFinding` 新增 `in_cisa_kev`、`epss_score`、`priority_tier`（`P0`–`P3`）字段，内置高频开源漏洞离线 CISA KEV 与 EPSS 情报库；
   - 结合函数级可达性自动计算 `P0`（可达 + KEV / EPSS≥0.5 / Critical）至 `P3`（未导入且非 KEV，可 VEX 延后），并同步透出至 CycloneDX 1.5 `properties`、PR 评论 Markdown 与 Web 工作台徽章。
2. **云原生 IaC 静态安全审计器（`openguard/scanners/iac_scanner.py`，接入 `OpenGuardAuditor` 与 Web 工作台）**：
   - **Docker Compose**：`OG-IAC-001`（`privileged: true`）、`OG-IAC-002`（挂载 `/var/run/docker.sock`）、`OG-IAC-003`（`network_mode: host` 与敏感 DB 端口绑定 `0.0.0.0`）；
   - **Kubernetes YAML**：`OG-IAC-004`（特权容器/提权）、`OG-IAC-005`（`hostNetwork/hostPID/hostIPC`）、`OG-IAC-006`（`runAsUser: 0` / `runAsNonRoot: false`）；
   - **Terraform HCL (`*.tf`)**：`OG-IAC-007`（入站 `0.0.0.0/0`）、`OG-IAC-008`（公网 S3 Bucket）、`OG-IAC-009`（禁用加密 `encrypted = false`）。

### 验证结果
- 新增 `tests/test_v15_kev_epss_and_iac.py` 并通过 `node --check openguard/web/static/app.js`，全量单测增至 **85 / 85 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #6 — 2026-11-22 01:28–01:34

### 本轮重点对标产品
- **Semgrep YAML Rules / FOSSA / Open Policy Agent (OPA)**：声明式策略即代码（Policy-as-Code），让研发与法务团队无需修改扫描器源码即可通过 YAML 自定义企业内部代码规范、许可证黑白名单与禁用组件清单。
- **Snyk / FOSSA / SonarQube 合规报告交付标准**：面向管理层与评审专家的离线单文件 HTML/PDF 报告必须首屏给出确定性 Quality Gate 门禁判定、P0–P3 优先级（含 KEV/EPSS/可达性）与清晰的问题分类。

### 核心发现与已落地改进
1. **声明式 Policy-as-Code 与自定义 YAML 规则引擎（`openguard/scanners/policy_engine.py`，接入 `AuditConfig` 与 `OpenGuardAuditor`）**：
   - 自动加载仓库 `.openguard/rules/*.{yml,yaml}` 与 `.openguard.yml` 中的 `custom_sast_rules`，支持 `pattern`、`paths`、`exclude_paths`、`severity`、`cwe` 与行内 `openguard: ignore` 豁免；
   - 支持 `.openguard.yml` 中声明式 `policy:` 块：`denied_licenses`（许可证黑名单）、`allowed_licenses`（严格许可证白名单）与 `denied_packages`（禁用包 P0 强阻断）。
2. **离线 HTML 与中文 PDF 审计报告同步升级（`html_reporter.py` + `pdf_reporter.py`）**：
   - HTML 报告升级漏洞卡片呈现 `[P0-P3]` 优先级 + Call-Graph 可达性 + CISA KEV + EPSS %，并为 CI/CD、Dockerfile、IaC、AI 安全、污点追踪与自定义策略呈现独立分类徽章；
   - PDF 报告首屏新增 **Quality Gate 门禁判定汇总表**（5 项硬性门禁逐项展示），漏洞清单列升级为 `优先级 / 可达性 (P0-P3 / KEV)`。

### 验证结果
- 新增 `tests/test_v16_policy_and_reports.py`，全量单测增至 **86 / 86 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #7 — 2026-11-22 02:28–02:34（里程碑发布 `v1.3.0`）

### 本轮重点对标产品
- **OpenSSF Scorecard（`Dependency-Update-Tool` / `CODEOWNERS` / Lockfile `sha512` Integrity）**：自动化依赖更新工具配置、关键路径代码审查归属以及锁文件完整性哈希校验，防止注册表中间人降级与锁文件投毒攻击。
- **Semgrep / Gitleaks / TruffleHog 大仓并发架构**：采用进程内多线程（共享内存、避免 Windows 进程派生开销）在不破坏确定性排序的前提下加速大型单仓扫描。

### 核心发现与已落地改进（整合发布 `v1.3.0`）
1. **锁文件防篡改与降级守卫（`openguard/scanners/install_script_scanner.py`）+ OpenSSF 卫生加固**：
   - 新增 `OG-SUP-LOCK-001`（CRITICAL）：检出 `package-lock.json` 中被篡改降级为明文 `http://` 的包下载地址；
   - 新增 `OG-SUP-LOCK-002`（HIGH）：检出缺失 `integrity` 哈希或降级为弱 `sha1` 的远端依赖；
   - 为 OpenGuard 仓库自身补齐 `.github/dependabot.yml`（覆盖 `pip` 与 `github-actions`）与 `.github/CODEOWNERS`。
2. **自适应多线程并发扫描（`secret_scanner.py` + `code_security_scanner.py` + `config.py`）**：
   - 当扫描文件数 ≥ 16 时自动启用 `ThreadPoolExecutor`（支持 `.openguard.yml` `max_workers` 配置），保持与单线程完全一致的确定性结果顺序。
3. **正式整合发布 `OpenGuard v1.3.0`**：
   - 同步版本号至 `1.3.0`（`pyproject.toml`、`__init__.py`、`models.py`），汇总 Round #2–#7 全部能力更新至 `README.md`、`CHANGELOG.md` 并打标 `v1.3.0`。

### 验证结果
- 新增 `tests/test_v17_lockfile_integrity_and_perf.py`（含 24 文件多线程 vs 单线程确定性一致校验），全量单测增至 **89 / 89 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**，已打标 `v1.3.0` 并双仓同步。

---

## Round #8 — 2026-11-22 03:28–03:34

### 本轮重点对标产品
- **Semgrep JS / GitHub CodeQL（Express / Next.js / Node.js 跨语句污点追踪）**：针对前端/Node 全栈项目，追踪 `req.query` / `req.body` / `req.params` / 解构赋值流入 `child_process.exec`、`res.send`、`fetch`/`axios`、`fs.readFile` 与动态属性写入（原型链污染），并识别 `DOMPurify.sanitize`、`path.basename`、`__proto__` 守卫以压低误报。
- **Ruff `.ruff_cache` / ESLint `--cache`（内容哈希增量扫描缓存）**：突破易受 `git checkout` 影响的 `mtime` 缓存，以 `SHA-256(文件内容 + 配置指纹 + 工具版本)` 作为复合缓存键，实现零脏缓存的亚秒级增量二次扫描。

### 核心发现与已落地改进
1. **JavaScript / TypeScript 跨语句污点分析引擎（`openguard/scanners/js_taint_analyzer.py`，接入 `CodeSecurityScanner`）**：
   - 支持追踪 Express/Next.js 外部输入与解构变量，检出 5 类高危数据流漏洞：
     - `OG-TAINT-JS-001` (CRITICAL, CWE-78)：Node.js `child_process.exec/execSync` 命令注入；
     - `OG-TAINT-JS-002` (HIGH, CWE-79)：反射/DOM XSS；
     - `OG-TAINT-JS-003` (HIGH, CWE-918)：出站 `fetch`/`axios` SSRF；
     - `OG-TAINT-JS-004` (HIGH, CWE-22)：`fs` 目录穿越；
     - `OG-TAINT-JS-005` (HIGH, CWE-1321)：动态属性键原型链污染；
   - 自动识别 `DOMPurify.sanitize`、`escapeHtml`、`path.basename`、`startsWith` 与 `__proto__` 校验守卫。
2. **内容哈希增量文件扫描缓存（`openguard/utils/scan_cache.py` + `cli.py` `--cache`）**：
   - 在 `<repo>/.openguard_cache/scan_cache.json` 持久化每文件密钥与 SAST 扫描结果；内容变更、配置指纹变更或版本升级均自动失效重扫；同步将 `.openguard_cache/` 加入默认排除目录与 `.gitignore`。

### 验证结果
- 新增 `tests/test_v18_js_taint_and_cache.py`（3 项专项测试），全量单测增至 **92 / 92 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #9 — 2026-11-22 04:28–04:34

### 本轮重点对标产品
- **CodeQL / SpotBugs (FindSecBugs) / Cppcheck / Rust Clippy**：跨语言系统级 SAST 核心缺陷模式——Java 原生反序列化（`ObjectInputStream.readObject`）、`Runtime.exec` 与 XXE；C/C++ 无边界内存拷贝（`gets`/`strcpy`/`strcat`/`sprintf`）与 `system()`；Rust `mem::transmute`、Shell 命令注入与缺少 `// SAFETY:` 注释的 `unsafe` 块（`clippy::undocumented_unsafe_blocks`）。
- **Snyk Org Inventory / OWASP Dependency-Track Portfolio**：面向组织安全团队与竞赛评审场景的多仓库批量审计架构，通过流式 **JSONL (`.jsonl`)** 输出适配 SIEM/BI 数据管道，并生成按风险排序的 Portfolio 排行榜。

### 核心发现与已落地改进
1. **7 语言 SAST 扩展（`openguard/scanners/code_security_scanner.py`）**：
   - **Java**：`OG-SAST-JAVA-001`（`ObjectInputStream` 反序列化）、`OG-SAST-JAVA-002`（`Runtime.exec`）、`OG-SAST-JAVA-003`（未禁用 DTD 的 XXE 风险）；
   - **C / C++**：`OG-SAST-CPP-001`（`gets`/`strcpy`/`strcat`/`sprintf` 缓冲区溢出）、`OG-SAST-CPP-002`（`system`/`popen`）；
   - **Rust**：`OG-SAST-RS-001`（`mem::transmute`）、`OG-SAST-RS-002`（`Command::new("sh")`）、`OG-SAST-RS-003`（未标注 `// SAFETY:` 的 `unsafe` 块）。
2. **组织/竞赛级多仓批量审计与 JSONL 流式输出（`openguard/portfolio.py` + `openguard batch`）**：
   - 自动发现目录下所有子项目并批量执行审计，边扫边写 **JSONL 流式日志**（`--jsonl-out`）并输出按门禁状态与评分排序的 **Portfolio Markdown 排行榜**（`--md-out`），支持 `--fail-on-gate` 门禁退出码。

### 验证结果
- 新增 `tests/test_v19_systems_sast_and_portfolio.py`（3 项专项测试），全量单测增至 **95 / 95 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #10 — 2026-11-22 05:28–05:34

### 本轮重点对标产品与行业动态
- **GitHub `dependency-review-action` / CycloneDX CLI `diff` / Interlynk `sbomqs`（NTIA Minimum Elements）**：在 PR/发布阶段不仅要生成 SBOM，还要能对比两份 SBOM 拦截“**许可证漂移（License Drift，如悄然引入 GPL/AGPL）**”与“**新增漏洞**”，并依据 NTIA/CISA 7 项最小要素对 SBOM 本身的完整度给出 0–10.0 质量评分。
- **2025–2026 头部开源生态高危 CVE 演进**：React Server Components (`CVE-2025-55182`, CVSS 10.0 KEV)、Next.js Server Functions (`CVE-2025-66478`, CVSS 10.0 KEV)、Brotli "HTTP2Shell" (`CVE-2026-111497`, CVSS 9.2) 以及 Axios 2026 递归 DoS / 原型链污染（`CVE-2026-67313` / `CVE-2026-67319`）。

### 核心发现与已落地改进
1. **SBOM Diff 供应链漂移对比 & NTIA 质量评分器（`openguard/sbom_tools.py` + `openguard sbom-diff` / `openguard sbom-score`）**：
   - `diff_cyclonedx_sboms` 精确对比两份 CycloneDX SBOM 的新增/移除/升级组件、许可证漂移（自动标记 Copyleft 风险引入）与新增/已修复漏洞，输出 PR 友好型 Markdown 并支持 `--fail-on-drift` 门禁；
   - `score_sbom_quality` 依据 7 项 NTIA/CISA 最小要素（规范版本、作者与时间戳、名称与版本锁定率、PURL 覆盖率、依赖关系图、SPDX 许可证覆盖率、VEX 丰富度）输出 0.0–10.0 质量分与等级，支持 `--min-score` 门槛控制。
2. **2025–2026 离线高危 CVE & CISA KEV 知识库扩容（`openguard/scanners/vuln_scanner.py`）**：
   - 新增 `CVE-2025-55182`（React）、`CVE-2025-66478`（Next.js）、`CVE-2026-111497`（Brotli）及 `CVE-2026-67313`/`CVE-2026-67319`（Axios）并同步补充 CISA KEV 与 EPSS 概率数据。

### 验证结果
- 新增 `tests/test_v20_sbom_diff_ntia_and_cves.py`（3 项专项测试），全量单测增至 **98 / 98 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**；OpenGuard 自生成 CycloneDX SBOM 通过 NTIA 质量评分验证（≥ 8.0 / 10.0）。

---

## Round #11 — 2026-11-22 06:28–06:36

### 本轮重点对标产品与行业动态
- **Biome / Ruff / Snyk / Homebrew CLI 开发者体验（DX）范式**：现代高口碑安全与代码分析 CLI 普遍强调“零摩擦冷启动（Auto-Discovery `init`）”与“主动式自检体检（`doctor`）”，能在首次接入时自动探测多语言技术栈并幂等生成配置，同时通过带可复制修复指令的 `doctor` 诊断解决环境/配置/钩子排错痛点。
- **Trivy / Semgrep / Snyk 机器可读 CLI 契约（Structured Output & Multi-Tier Exit Codes）**：CI/CD 与自动化脚本消费安全工具输出时，最忌讳 `--json` 模式下混入 Rich 装饰横幅导致 `jq` 解析崩溃，以及退出码不区分“发现安全问题（1）”“用户输入/路径错误（2）”“运行时异常（3）”，且老项目渐进接入普遍需要非阻塞观察模式 `--audit-mode`。
- **架构文档同步性自检**：对照仓库源码发现 `docs/ARCHITECTURE.md` 仍停留在 v1.1 描述（仅列 7 生态），亟需同步至 v1.3+ 完整技术全貌。

### 核心发现与已落地改进
1. **零摩擦仓库初始化与主动环境体检引擎（`openguard/dx.py` + `openguard init` / `openguard doctor`）**：
   - `detect_repo_stack` + `init_repository`：自动扫描目标仓库清单文件（PyPI/npm/Go/Cargo/Maven/NuGet/RubyGems/Composer/Docker/IaC/GitHub Actions/AI Rules）与主许可证，幂等生成定制化 `.openguard.yml`、`.openguardignore` 与 `.openguard/rules/starter_policy.yml`（默认不覆盖已有文件，支持 `--force` 与 `--json`）；
   - `run_doctor`：执行 7 项端到端安全就绪度体检（`OG-DOC-01` Python 版本、`OG-DOC-02` Git 工具链与仓库、`OG-DOC-03` `.openguard.yml` 语法校验、`OG-DOC-04` Pre-commit 防线、`OG-DOC-05` CI/CD 与 Dependabot/CODEOWNERS、`OG-DOC-06` MCP Server 工具注册就绪度、`OG-DOC-07` 自定义策略 YAML 与生态清单），每项均附 `OK/WARN/ERROR` 状态与一键修复指令。
2. **机器可读 CLI 契约升级（`openguard/cli.py`）**：
   - `openguard scan` 新增 `--json`（向 `stdout` 输出纯净 JSON 报告，所有提示与错误严格分流至 `stderr`，可直接管道 `| jq`）与 `--audit-mode`（命中 `--fail-on` 仍返回 `0`，适配老项目灰度接入 CI）；
   - 建立标准 4 级退出码约定：`0` 通过/观察模式、`1` 触发安全门禁阈值、`2` 用户输入/路径/无效参数错误、`3` 运行时异常。
3. **系统架构文档全量对齐（`docs/ARCHITECTURE.md`）**：
   - 同步更新架构图与核心算法章节至 v1.3+（覆盖 10 生态 SBOM、7 语言 SAST + Python/JS 污点分析、Base62 CRC32、CISA KEV/EPSS、Call-Graph VEX、AI Rules/Unicode/MCP 防线、IaC、Policy-as-Code、SLSA v1.0、增量缓存、MCP Server、多仓 `batch`、`sbom-diff/sbom-score` 及 `init/doctor`）。

### 验证结果
- 新增 `tests/test_v21_dx_init_doctor_and_cli_json.py`（3 项综合测试），全量单测增至 **101 / 101 通过**；
- `openguard doctor .` 实测 `OK=6 | WARN=1 | ERROR=0`（精准提示可补充本地 pre-commit 钩子）；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**（74 文件 / 16,761 行）。

---

## Round #12 — 2026-11-22 07:28–07:36

### 本轮重点对标产品与行业动态
- **Snyk MCP Server / Semgrep Guardian MCP (2025–2026)**：面向 AI 编程助手（Claude Code / Cursor / Windsurf / Antigravity）的新一代安全 MCP 服务不再局限于“扫代码/查包”，还向 Agent 暴露**仓库安全态势自检（Posture）**与 **SBOM 合规质量评估**工具，使 AI 代理在提交前能自主核查仓库防线完整度与 NTIA/EU CRA SBOM 达标状态。
- **OWASP Dependency-Track v5 (*Hyades*) + OpenSSF Scorecard + `sbomqs` 仪表盘 UX**：现代供应链安全工作台强调将 **SBOM 质量分（NTIA 最小要素完整度）** 与 **仓库工程态势（Scorecard / Doctor Readiness）** 同屏呈现在工作台中，解决“有 SBOM 但质量不达标”的盲区。
- **文档一致性巡检**：检查发现 `docs/INSTALLATION_AND_USAGE.md` 仍停留在早期 CLI 文档，尚未收录 `init` / `doctor` / `batch` / `sbom-diff` / `sbom-score` / `attest` / `mcp` 及 `--json` / `--audit-mode` / `--cache`。

### 核心发现与已落地改进
1. **MCP Server 升级至 6 项 AI 代理安全工具（`openguard/mcp_server.py`）**：
   - 新增 `diagnose_repo_posture`（调用 7 项 Doctor 诊断，向 AI 代理返回仓库防线状态与一键修复指令）；
   - 新增 `evaluate_sbom_quality`（支持直接传入仓库目录或 CycloneDX JSON 文件，返回 0–10.0 NTIA/CISA 合规评分、等级与 7 要素明细）。
2. **Web 工作台 & REST API 安全态势与 NTIA SBOM 质量可视化（`openguard/web/app.py` + `index.html` + `app.js`）**：
   - 新增 `GET /api/doctor?target=...` 与 `GET /api/sbom-quality/{scan_id}` REST 接口；
   - Web 工作台总览页新增 **仓库安全态势与工具链自检（Doctor Posture）** 卡片，供应链 SBOM 页新增 **NTIA / CISA SBOM 质量评分与合规要素** 面板（全程经 `mountEscapedHtml` + `esc()` 安全渲染，零 XSS 风险），并同步修正空态文案（7 生态 → 10 生态）。
3. **安装与使用文档全量更新（`docs/INSTALLATION_AND_USAGE.md`）**：
   - 全面补齐 v1.3+ 全命令参考、Claude Code / Cursor `mcp.json` 一键配置示例与 Policy-as-Code 策略说明。

### 验证结果
- `node --check openguard/web/static/app.js` 语法零错误；
- 新增 `tests/test_v22_mcp_posture_and_web_sbom_quality.py`（2 项端到端测试），全量单测增至 **103 / 103 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #13 (`v1.4.0` 里程碑) — 2026-11-22 08:28–08:36

### 本轮重点对标产品与行业动态
- **GitHub Secret Scanning / TruffleHog / Gitleaks / MongoDB Kingfisher / GitGuardian (2025–2026)**：随着 AI 辅助编程（Claude Code / Cursor / Copilot）普及，开发者仓库中的 AI 网关与 Serverless 凭据泄露激增（Anthropic Admin/OAuth Token、OpenRouter `sk-or-v1-*`、xAI Grok `xai-*`、Perplexity `pplx-*`、LangSmith `lsv2_*`、Vercel Blob `vercel_blob_rw_*`、Supabase `sb_secret_*`/`sbp_*`、Linear `lin_api_*`）。
- **高精度语义降噪（Supabase JWT `anon` vs `service_role`）**：GitGuardian 与 TruffleHog 的关键降噪实践之一是解码 JWT 载荷——将前端公开设计的 Supabase `anon` Key 静默剔除，避免客户端代码误报，同时把具有全库超级权限的 `service_role` JWT 升级为独立 `CRITICAL` 告警。
- **里程碑发版梳理**：自 `v1.3.0` 起已连续完成 6 轮深度演进（JS 污点分析、SHA-256 增量缓存、7 语言 SAST、多仓 `batch`、SBOM Diff & NTIA 质量评分、2025–2026 高危 CVE、`init`/`doctor`/`--json`/`--audit-mode`、6 工具 MCP、Web Doctor/NTIA 面板与 54 条 AI/云凭据规则），具备发布 **`v1.4.0`** 里程碑的完整条件。

### 核心发现与已落地改进
1. **54 条现代 AI & 云凭据规则库与 Supabase JWT 角色智能判别（`openguard/scanners/secret_rules.py`）**：
   - 规则总数从 46 条扩容至 **54 条**：新增 `OG-SEC-043`（Supabase `service_role` 特权 JWT，`CRITICAL`）、`OG-SEC-044`（Supabase `sb_secret_`/`sbp_`）、`OG-SEC-045`（OpenRouter）、`OG-SEC-046`（xAI Grok）、`OG-SEC-047`（Perplexity）、`OG-SEC-048`（Vercel Blob）、`OG-SEC-049`（LangSmith）、`OG-SEC-050`（Linear）；
   - 升级 `OG-SEC-012` 覆盖 Anthropic `api03`/`admin01`/`oat01`/`ort01`，扩展 `OG-SEC-016` 覆盖豆包/火山方舟 Ark/混元/阶跃星辰/OpenRouter/Mistral/Cohere/Perplexity；
   - 实现 `is_supabase_anon_jwt` 与 `validate_supabase_service_role_jwt`，对客户端公开 `anon` JWT 零误报抑制、对 `service_role` JWT 精准升危至 `CRITICAL` 且不重复触发 `OG-SEC-032`。
2. **`v1.4.0` 里程碑发版与 `README.md` / `CHANGELOG.md` 全面刷新**：
   - 更新 `openguard/__init__.py`、`pyproject.toml` 至 `1.4.0` 并重装可编辑包；刷新 `README.md` 亮点、架构 Mermaid 图与快速上手命令。

### 验证结果
- 新增 `tests/test_v23_ai_cloud_secrets_and_supabase_jwt.py`（3 项专项测试，全程动态构造测试 Token 杜绝静态泄露误触发），全量单测增至 **106 / 106 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**；打标 `v1.4.0` 并双仓同步。

---

## Round #14 — 2026-11-22 09:28–09:36

### 本轮重点对标产品与行业动态
- **Datadog GuardDog / Socket.dev 恶意包静态行为启发式引擎**：相比仅依赖已知 CVE 签名，现代供应链安全工具重点通过静态语义与行为关联拦截零日恶意包——尤其是 Python `setup.py` `cmdclass` 覆写安装命令、`.pth` 启动期自动执行持久化后门（`import ...` 随解释器启动自动执行）以及 `os.environ` 凭据读取与网络外传的组合特征。
- **2025–2026 三大真实供应链蠕虫/投毒事件静态 IOC 复盘**：
  1. **Shai-Hulud / Mini Shai-Hulud（npm & PyPI 跨生态蠕虫）**：利用 `.pth` 启动钩子与窃密外传持续感染开发机与 CI；
  2. **s1ngularity / Nx 投毒事件（npm）**：通过 `package.json` `postinstall: "node telemetry.js"` 间接调用本地 JS 脚本，武器化本机 AI 编程 CLI（`claude --dangerously-skip-permissions`、`gemini --yolo`、`--trust-all-tools`）批量检索 `.env`/SSH 私钥并外发；
  3. **tj-actions/changed-files (`CVE-2025-30066`, CISA KEV) & `reviewdog/action-setup` (`CVE-2025-30154`)**：篡改可变 Action Tag 并通过日志输出窃取 CI Secrets。

### 核心发现与已落地改进
1. **供应链蠕虫与 GuardDog 行为防线升级（`openguard/scanners/install_script_scanner.py`）**：
   - **`OG-SUP-PY-002`（Python `.pth` 启动持久化后门）**：扫描仓库内所有 `*.pth` 文件，拦截含可执行 `import ` 语句的恶意持久化钩子（含 `exec`/`eval`/`base64`/`subprocess`/`socket` 时直升 `CRITICAL`/`P0`，纯路径 `.pth` 零误报）；
   - **`OG-SUP-PY-003`（`setup.py` GuardDog `cmdclass` 与凭据外传关联）**：AST 识别 `cmdclass={"install"|"develop"|"egg_info"|"build_py"}` 覆写，以及 `os.environ`/`.aws`/`.npmrc` 读取与网络请求或 `base64`/`zlib` 解混淆的攻击链组合；
   - **`OG-SUP-NPM-004` & `OG-SUP-NPM-005`（npm 联动 JS 脚本溯源 & AI CLI 劫持拦截）**：解析 `package.json` 生命周期钩子中引用的本地脚本（如 `node telemetry.js`），精准捕获 s1ngularity/Nx 风格的 AI CLI 越权标志（`--dangerously-skip-permissions`/`--yolo`/`--trust-all-tools`）、破坏性 Shell 注入与 `process.env` 凭据外传（如 `webhook.site`/`fetch`/`https.request`）。
2. **CI/CD 已知投毒 Action 与日志泄密防线（`openguard/scanners/ci_workflow_scanner.py`）**：
   - **`OG-CI-007`（`CRITICAL`）**：当工作流通过可变 Tag 引用历史曾遭投毒的高危 Action（`tj-actions/changed-files`、`tj-actions/eslint-changed-files`、`reviewdog/action-setup`）时立即升级为 `CRITICAL` 阻断（已锁 40 位 Commit SHA 不误报）；
   - **`OG-CI-008`（`HIGH`）**：检测 `${{ toJSON(secrets) }}` 与 `printenv | base64` 等构建日志凭据转储行为。

### 验证结果
- 新增 `tests/test_v24_supply_chain_worms_and_ci_compromise.py`（4 项专项测试），全量单测增至 **110 / 110 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #15 — 2026-11-22 10:28–10:35

### 本轮重点对标产品与行业动态
- **Google OSV-Scanner V2 Guided Remediation (`osv-scanner fix`) & Renovate 依赖自动修复**：多语言供应链修复最大的落地阻力在于（1）覆盖生态过窄（仅支持 Python/npm 而忽略 Go/Rust/Java），以及（2）当某个 CVE 的最小安全版本跨越主版本边界（Breaking Major，如 `5.x -> 6.x`、Cargo `0.x -> 0.y` 或 Go v2+ import 路径变化）时，盲目升级极易导致构建破坏；业界标杆做法是明确标出 `[BREAKING MAJOR]` 告警并提供 `--no-major` 安全保护开关。
- **SecretBench / TruffleHog / GitGuardian 现代凭据评测基准**：最新基准评测重点考察扫描器面对“高仿真实形态诱饵”的区分能力——特别是 BaaS 公开客户端 **Supabase `anon` JWT** vs 致命后端 `service_role` JWT，以及单测中未通过 Base62 CRC32 校验的伪造 `ghp_` Token。

### 核心发现与已落地改进
1. **6 生态漏洞依赖安全自动升级与跨主版本保护（`openguard/remediation/dep_remediator.py` + `openguard/cli.py`）**：
   - 将 `openguard autofix --deps` 支持清单从 3 种扩展至 **6 种**：在原有 `requirements*.txt`、`pyproject.toml`、`package.json` 基础上，新增 **`go.mod`**（保留 `// indirect` 注释与 v2+ import 路径风险提示）、**`Cargo.toml`**（同时支持简写与 `{ version = "...", features = [...] }` 内联表）及 **`pom.xml`**（精准定位 `<dependency>` 块内 `<version>`）；
   - 新增 SemVer 跨主版本破坏性变更探测（`breaking_warnings`）与 `--no-major`（`allow_major=False`）护栏，支持仅自动合入 patch/minor 安全补丁并清晰汇总跳过的破坏性大版本升级。
2. **基准评测语料扩容至 260 条并重新实测（`benchmarks/corpus_generator.py` + `benchmarks/BENCHMARK_REPORT.md` + `README.md`）**：
   - 将基准测试集从 220 条扩容至 **260 条（120 正例 + 140 负例诱饵）**：新增 10 条 2025–2026 AI 网关密钥（OpenRouter/xAI）、10 条 Supabase `service_role` JWT、10 条客户端公开 Supabase `anon` JWT 诱饵、10 条单测中 CRC32 校验失败的伪造 `ghp_` Token，并将正例 `ghp_` 升级为真 Base62 CRC32 签名；
   - 实测结果：Pure Regex FPR 升至 **67.86%**（F1 `0.7164`），OpenGuard 三阶混合引擎仍保持 **Precision 1.0000 / Recall 1.0000 / F1 1.0000 / FPR 0.0000**（`54.54 ms`）。

### 验证结果
- 新增 `tests/test_v25_multi_eco_remediation_and_benchmark.py`（3 项专项测试），全量单测增至 **113 / 113 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #16 — 2026-11-22 11:28–11:36

### 本轮重点对标产品与行业动态
- **EU Cyber Resilience Act (CRA 2026) / NIST SSDF (SP 800-218) / OWASP SCVS + Trivy & Endor Labs 合规报告映射**：欧盟 CRA 强制要求软件提供方具备机读 SBOM、基于可达性的 VEX 可利用性证明（支撑 24h/72h ENISA 披露）、`SECURITY.md` 漏洞协调披露政策及安全 SDLC 门禁证据；业界领先工具将扫描产出直接映射至 **CRA Annex I / Art. 14**、**NIST SSDF** 与 **OWASP SCVS** 审计控制矩阵。
- **Trivy / Gitleaks / Checkov 敏感提交文件与容器镜像层卫生防线**：纯文本密钥扫描器通常会跳过二进制文件（如 `.p12`/`.pfx`/`.jks`/`.keystore`），且 Dockerfile 中 `COPY .env` / `COPY *.pem` 会将本地凭据永久烘焙进镜像层。

### 核心发现与已落地改进
1. **EU CRA / NIST SSDF / OWASP SCVS 8 项合规映射引擎（`openguard/compliance.py` + `openguard compliance` + Web `/api/compliance/{scan_id}` + Markdown 报告内嵌）**：
   - 将 OpenGuard 现有 SBOM NTIA 评分、CISA KEV/Call-Graph VEX 研判、`SECURITY.md`、零凭据泄露、许可证零冲突、SAST/IaC/CI 加固与零恶意安装钩子统一映射为 8 项确定性监管控制项（`OG-CMP-01`–`08`）；
   - 新增 CLI **`openguard compliance [target] [--json] [-o report.md] [--fail-on-noncompliant]`**、REST API **`GET /api/compliance/{scan_id}`**，并在 `render_markdown_report()` 中自动追加第 9 节国际合规映射摘要表。
2. **敏感提交文件与 Dockerfile 凭据打包防线（`openguard/scanners/iac_scanner.py` + `dockerfile_scanner.py`）**：
   - **`OG-HYG-001` (`CRITICAL`)**：拦截误提交至仓库的二进制证书库与私钥/包仓凭据文件（`id_rsa`/`id_ed25519`/`*.p12`/`*.pfx`/`*.jks`/`*.keystore`/`.pypirc`/`.netrc`/`.htpasswd`）；
   - **`OG-HYG-002` (`HIGH`)**：拦截误提交的运行时 `.env` / `.env.production` 文件（自动放行 `.env.example`/`.sample`/`.template`/`.dist`/`.test`/`.openguard.local`）；
   - **`OG-DOCKER-006` (`HIGH`)**：拦截 Dockerfile 通过 `COPY`/`ADD` 将 `.env`/`.npmrc`/`.pypirc`/`*.pem`/`*.key`/`*.p12` 打包进容器镜像层（放行 `.env.example`）。

### 验证结果
- 新增 `tests/test_v26_compliance_and_sensitive_hygiene.py`（3 项综合测试），全量单测增至 **116 / 116 通过**；
- `openguard compliance . --offline` 实测 OpenGuard 自身 **8/8 (100.0% COMPLIANT)**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #17 — 2026-11-22 12:28–12:35

### 本轮重点对标产品与行业动态
- **Protect AI ModelScan / Trail of Bits Fickling & OWASP LLM03 (AI 供应链安全)**：高校与工业界开源 AI 项目广泛使用 PyTorch `.pt`/`.pth`/`.bin` 与 Pickle 模型权重，而 Pickle 本质上是基于栈的虚拟机代码（`GLOBAL` / `INST` / `STACK_GLOBAL` + `REDUCE`），在调用 `torch.load()` 时即可触发无交互 RCE；同时 HuggingFace `trust_remote_code=True` 与 `numpy.load(allow_pickle=True)` 构成 AI 供应链核心代码级执行入口（OWASP LLM03）。
- **零执行安全反汇编原理**：基于 Python 标准库 `pickletools.genops()` + `zipfile` 静态反汇编原始 Pickle 与 PyTorch ZIP 归档内的 `archive/data.pkl`，无需执行 `pickle.load()` 即可零风险检出 `os.system`/`posix.system`/`subprocess.Popen`/`builtins.eval`/`operator.attrgetter` 等恶意执行原语，零多余外部依赖。

### 核心发现与已落地改进
1. **AI/ML 模型权重反序列化投毒扫描器（`openguard/scanners/ml_model_scanner.py` + `auditor.py` 集成）**：
   - **`OG-ML-001` (`CRITICAL`, `CWE-502`)**：零执行静态反汇编 `*.pkl`、`*.pickle`、`*.pt`、`*.pth`（二进制）、`*.ckpt`、`*.joblib`、`*.bin`（覆盖原始 Pickle 协议 0–5 及 PyTorch ZIP 打包权重内的 `data.pkl`），追踪 `GLOBAL`/`INST`/`STACK_GLOBAL` 指令栈拦截高危执行原语，良性模型权重零误报，并建议迁移至 `safetensors`。
2. **ML 框架静态代码安全规则扩容（`openguard/scanners/code_security_scanner.py`）**：
   - **`OG-SAST-ML-001` (`HIGH`)**：检出未设置 `weights_only=True`（或显式 `weights_only=False`）的 `torch.load()` 调用；
   - **`OG-SAST-ML-002` (`HIGH`)**：检出 HuggingFace `from_pretrained(..., trust_remote_code=True)` / `load_dataset(..., trust_remote_code=True)` 远端代码自动执行；
   - **`OG-SAST-ML-003` (`MEDIUM`)**：检出 `np.load(..., allow_pickle=True)` / `numpy.load(..., allow_pickle=True)` 反序列化隐患。
3. **MCP Server 扩容至 7 项 AI 代理工具（`openguard/mcp_server.py`）**：
   - 新增第 7 项工具 **`evaluate_compliance`**，使 Claude Code / Cursor / Antigravity 可一键评估目标仓库的 EU CRA / NIST SSDF / OWASP SCVS 8 项合规状态与 VEX 研判汇总。

### 验证结果
- 新增 `tests/test_v27_ml_model_security_and_mcp_compliance.py`（3 项专项测试），全量单测增至 **119 / 119 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #18 — 2026-11-22 13:28–13:36

### 本轮重点对标产品与行业动态
- **OWASP CycloneDX 1.6 ML-BOM / AIBOM & `cdxgen aibom` (2025–2026)**：随着 EU AI Act 与 NIST AI RMF 落地，传统仅覆盖软件包的 SBOM 已无法满足 AI 项目的供应链透明度要求。业界前沿工具通过静态代码与产物发现自动生成 **CycloneDX 1.6 ML-BOM（AIBOM）**，统一记录本地模型权重（SafeTensors / GGUF / ONNX / PyTorch，含 SHA-256 摘要与格式安全标记）、HuggingFace 开源模型与数据集引用（`pkg:huggingface/...` 与 `revision` 锁定状态）以及托管 LLM API 模型调用（OpenAI / Anthropic / Gemini / DeepSeek / Qwen / GLM 等），并附带 `modelCard` 元数据。
- **Web 合规可视化闭环**：将上轮已落地的 EU CRA / NIST SSDF / OWASP SCVS 合规映射 API（`/api/compliance/{scan_id}`）直接呈现在 Web 工作台总览页，形成“质量门禁 + Doctor 态势 + 国际监管合规”三位一体视图。

### 核心发现与已落地改进
1. **CycloneDX 1.6 AI 物料清单（AIBOM / ML-BOM）静态发现引擎（`openguard/aibom.py` + `openguard aibom` + Web `/api/aibom`）**：
   - 自动发现本地模型权重（`.safetensors`/`.gguf`/`.onnx`/`.pt`/`.ckpt`/`.pkl`/`.h5`，计算 SHA-256 摘要并区分安全格式 vs Pickle 反序列化风险）、Python AST HuggingFace `from_pretrained` / `load_dataset` 引用及 Python/JS/TS 托管 LLM API 模型调用；
   - 输出符合 **CycloneDX 1.6** 规范的 JSON（`type: "machine-learning-model"` / `"data"`、`hashes`、`purl`、`modelCard`），支持 `openguard aibom [target] [-o aibom.cdx.json] [--json]` 与 `GET /api/aibom?target=...`。
2. **Web 工作台总览页新增 EU CRA / NIST SSDF / OWASP SCVS 合规映射面板（`index.html` + `app.js`）**：
   - 审计完成后自动拉取 `/api/compliance/{scan_id}`，在总览页安全渲染 8 项国际监管控制项达标率与审计证据。

### 验证结果
- `node --check openguard/web/static/app.js` 语法零错误；
- 新增 `tests/test_v28_aibom_and_web_compliance.py`（2 项综合测试），全量单测增至 **121 / 121 通过**；
- 自身审计：**100.0/100 (A+)**，**Quality Gate: PASSED**。

---

## Round #19 — 2026-11-26 21:00–21:12

### 本轮重点（零 Bug 优先 + 校内 `git.hust.edu.cn` CI 加固 + 前后端/文档一致性打磨）
- **跨版本与运行期边界缺陷排查**：逐项审查 `config.py`、`auditor.py`、`dependency_parser.py`、`license_analyzer.py`、`mcp_server.py`、`cli.py` 与 `hook_installer.py`，定位并修复以下潜在故障点：
  1. `load_config(".")` 传入 `str` 时触发 `TypeError`；
  2. `_audit_remote_repo()` 清理钩子使用 Python 3.12 专属 `onexc` 参数，在 `python:3.11-slim`（`.gitlab-ci.yml` 默认镜像）运行远程仓库清理时存在兼容风险；
  3. 仅 Python 3.11+ 内置 `tomllib`，Python 3.10 环境缺少 `tomli` 回退；
  4. `OpenGuardAuditor._audit_local_path()` 当外部传入 `AuditConfig` 时（如 `MCP Server` / `Web AutoFix` / `cli compliance`）未继承仓库 `.openguard.yml` 的 `policy` 与自定义规则，且存在原地修改 `self.base_config` 的隐患；
  5. `HookInstaller.PRE_COMMIT_SCRIPT` 提示了不存在的 `--dry-run` 参数，且生成的 GitHub Actions 模板未锁定 40 位 Commit SHA；
  6. `requirements.txt` 残留未被引用的 `python-docx` 依赖，拖慢校内 GitLab CI 容器冷启动。

### 已落地改进
1. **核心可靠性与跨 Python 3.10–3.14 兼容修复**：
   - `load_config` / `load_ignore_patterns` 入口强制 `Path(root_path)`；`auditor.py` 新增 `_safe_rmtree()` 与无副作用 `model_copy(deep=True)` 配置合并；`dependency_parser.py` / `license_analyzer.py` / `pyproject.toml` 补齐 `tomli` 回退；
   - `mcp_server.py` 与 `cli.py` 统一 UTF-8 `stdin/stdout/stderr` 编码保护、仓库配置加载及缺失路径优雅退出码 `2`。
2. **校内 GitLab CI（`git.hust.edu.cn`）与 Web/文档一致性升级**：
   - 移除 `requirements.txt` 冗余 `python-docx`，升级 `.gitlab-ci.yml` 增加 `openguard compliance . --offline --fail-on-noncompliant` 与 `openguard doctor .` 门禁；
   - `web/app.py`、`index.html`、`app.js` 补全 `compliance` 导出、SLSA 菜单项、`allow_major` 透传、动态版本号徽章与 `OG-ML-`/`OG-HYG-`/`OG-TAINT-` 分类标签；同步刷新 `README.md` 与 `CHANGELOG.md`。

### 验证结果
- 新增 `tests/test_v29_reliability_compat_and_ci.py`（5 项回归测试），全量单测增至 **126 / 126 通过**；
- `node --check openguard/web/static/app.js`、`openguard scan . --offline --fail-on high`（**100.0/100 (A+)**, **Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）、`openguard doctor .` 全部通过。

---

## Round #20 — 2026-11-26 21:28–21:35

### 本轮重点（零 Bug 深度排查 + AI 供应链防线与 Web AIBOM 闭环）
1. **ML Pickle 反汇编器备忘录混淆盲区修复 (`ml_model_scanner.py`)**：发现 `inspect_pickle_bytes()` 此前仅维护 `str_stack`，未跟踪 Pickle Protocol 4/5 的 `MEMOIZE`/`PUT`/`BINPUT` 与 `GET`/`BINGET` 备忘录指令，导致攻击者将模块名存入备忘录再 `BINGET` + `STACK_GLOBAL` 时会漏报；现已补全备忘录寄存器追踪及 `marshal.loads` / `types.FunctionType` 高危原语。
2. **`aibom.py` `*.bin` 排除冲突修复**：`DEFAULT_EXCLUDE_PATTERNS` 中的 `*.bin` 会导致 `discover_ai_assets()` 跳过 `pytorch_model.bin`；现已与 `MLModelScanner` 对齐，自动放行并基于文件头/命名识别 PyTorch/Pickle `.bin` 权重，并新增 xAI `grok-*` 模型识别。
3. **Web 工作台 CycloneDX 1.6 AIBOM 闭环（`web/app.py` + `index.html` + `app.js`）**：新增 `GET /api/export/{scan_id}/aibom` 导出端点、导出菜单 `CycloneDX 1.6 AIBOM (ML-BOM)` 入口，以及总览页实时 AIBOM 模型/数据集台账面板。

### 验证结果
- 新增 `tests/test_v30_aibom_pickle_memo_and_web.py`（3 项回归测试），全量单测增至 **129 / 129 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #21 — 2026-11-26 22:28–22:36

### 本轮重点（SBOM `bom-ref` 一致性修复 + GitLab CI 防线补齐）
1. **CycloneDX 1.5 `bom-ref` 引用一致性修复 (`sarif_sbom_reporter.py`)**：当组件无 `purl` 时，`render_cyclonedx()` 原先使用 `c.name` 构建 `comp_ref_by_name`，导致与 `components[].bom-ref`（`ecosystem:name@version`）脱节；现已统一引用映射，并更新 SARIF `informationUri` 至 `https://git.hust.edu.cn/U202414594/openguard`。
2. **GitLab CI（`.gitlab-ci.yml`）检测盲区修复 (`ci_workflow_scanner.py`)**：修复 `_scan_gitlab_ci()` 对未写 `:latest` 的无标签镜像（如 `image: python`）漏报的问题（同时放行 `$CI_REGISTRY_IMAGE` 变量与带港口/域名路径的固定版本镜像），并补齐 `OG-CI-008` 构建日志凭据转储拦截。

### 验证结果
- 新增 `tests/test_v31_sarif_sbom_and_gitlab_ci.py`（2 项回归测试），全量单测增至 **131 / 131 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #22 — 2026-11-27 11:28–11:36

### 本轮重点（多阶段 Dockerfile 精度修复 + SQLite WAL 并发加固 + PDF 合规映射章节）
1. **多阶段 Dockerfile 误报/漏报修复 (`dockerfile_scanner.py`)**：
   - 修复多阶段构建 `FROM stage1 AS builder` 切换至新阶段时沿用前序 `USER` 导致最终 `root` 阶段漏报 `OG-DOCKER-002` 的问题；支持记录 `AS <alias>` 阶段继承，避免 `FROM builder` 误报 `OG-DOCKER-001`；
   - 修复带端口私有仓库地址（`FROM registry.internal:5000/org/app`）因镜像名含 `:` 导致未锁版本标签漏报 `OG-DOCKER-001` 的缺陷。
2. **Web SQLite 并发与事务保护 (`web/storage.py`)**：启用 `journal_mode=WAL`、`busy_timeout=5000` 与异常自动 `rollback()`。
3. **PDF 报告防崩溃与合规闭环 (`reporters/pdf_reporter.py`)**：修复空 `dimensions` 边界崩溃并动态对齐维度名，在中文 PDF 中新增第 7 节 **EU CRA / NIST SSDF / OWASP SCVS 合规映射摘要表**。

### 验证结果
- 新增 `tests/test_v32_dockerfile_storage_and_pdf.py`（3 项回归测试），全量单测增至 **134 / 134 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #23 — 2026-11-27 12:28–13:34

### 本轮重点（自动脱敏重构 RHS 修复 + 敏感私钥卫生扩展）
1. **自动脱敏重构键名误替换 Bug 修复 (`remediation/secret_remediator.py`)**：此前正则首匹配导致 `"openai_api_key": "sk-..."` 中的键名被替换为 `os.getenv(...)`；现严格在 `:`/`=` 右侧定位值并支持 `.env` 未加引号凭据值重构。
2. **敏感提交物防线扩展 (`scanners/iac_scanner.py`)**：`OG-HYG-001` 补充 `privkey.pem`、`private.pem`、`private.key`、`id_rsa.key` 与 `*.ovpn`，同时保持公共证书零误报。

### 验证结果
- 新增 `tests/test_v33_remediator_rhs_and_hygiene.py`（2 项回归测试），全量单测增至 **136 / 136 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #24 — 2026-11-27 15:28–15:35

### 本轮重点（npm 生命周期脚本全链路追踪 + Policy-as-Code PEP 503 归一化）
1. **npm 安装脚本跨语言联动追踪 (`install_script_scanner.py`)**：
   - `NPM_SCRIPT_PATTERNS` 新增 `node -e` / `python -c` 高危内联子进程/下载执行拦截；
   - 联动脚本追踪从 `.js/.cjs/.mjs` 扩展至 `.sh` / `.py`（覆盖 `sh ./setup.sh`、`python install.py` 等绕过模式）。
2. **Policy-as-Code PEP 503 归一化修复 (`policy_engine.py`)**：修复 `policy.denied_packages` 中 `evil_pkg` 与清单 `evil-pkg` 因分隔符差异未命中阻断的缺陷。

### 验证结果
- 新增 `tests/test_v34_install_script_and_policy_norm.py`（2 项回归测试），全量单测增至 **138 / 138 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #25 — 2026-11-27 16:28–16:35

### 本轮重点（Typosquatting 零误报修复 + OSV 分批扩容 + 依赖修复路径防穿越）
1. **PyPI PEP 503 Typosquatting 误报消除与 OSV 分块查询 (`vuln_scanner.py`)**：避免 `python_dotenv` 等下划线合法包被误判为 `python-dotenv` 仿冒包，同时将 OSV 批量查询从硬截断 60 条升级为 60 条/批全量遍历。
2. **依赖自动修复路径边界防护 (`dep_remediator.py`)**：校验 `fpath.is_relative_to(root)` 阻断异常 `source_file` 越界写入。

### 验证结果
- 新增 `tests/test_v35_vuln_typosquat_pep503_and_dep_guard.py`（2 项回归测试），全量单测增至 **140 / 140 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #26 — 2026-11-27 17:28–17:35

### 本轮重点（Git Diff 中文/删除文件修复 + 多仓批量审计配置继承）
1. **`baseline.get_git_diff_added_lines()` 边界修复 (`baseline.py`)**：加入 `diff --git` 与 `+++ /dev/null` 状态重置，防止删除文件污染后续文件行号统计，并启用 `git -c core.quotepath=false` 原生支持中文/Unicode 路径。
2. **多仓组合审计配置完整继承 (`portfolio.py`)**：`PortfolioAuditor` 改为通过 `load_config()` 加载各子仓库 `.openguard.yml`。

### 验证结果
- 新增 `tests/test_v36_baseline_diff_and_portfolio_cfg.py`（2 项回归测试），全量单测增至 **142 / 142 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #27 — 2026-11-27 18:28–18:35

### 本轮重点（2025–2026 CVE Call-Graph 符号补全 + 评分权重边界保护）
1. **Call-Graph 符号表扩展 (`reachability_analyzer.py`)**：补全 `CVE-2026-67319`/`67313`（Axios）与 `CVE-2025-55182`/`66478`（React RSC/Next.js）危险调用符号映射。
2. **评分权重鲁棒性加固 (`scoring/engine.py`)**：与 `DEFAULT_WEIGHTS` 安全合并并拦截负权重/全零权重。

### 验证结果
- 新增 `tests/test_v37_reachability_2026_and_weights.py`（2 项回归测试），全量单测增至 **144 / 144 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #28 — 2026-11-27 19:28–19:35

### 本轮重点（`loc_counter` Python 文档字符串统计与 `.github` 目录修复）
1. **Python 三引号注释块精准闭合 (`utils/loc_counter.py`)**：修复 `("'''", '"""')` 分隔符不一致导致 `"""..."""` 未统计为注释、以及 `'''...'''` 无法闭合吞并后续有效代码行的缺陷。
2. **`.github` 工作流计入有效统计**：将目录过滤 `not d.startswith(".git")` 改为 `d != ".git"`。

### 验证结果
- 新增 `tests/test_v38_loc_counter_docstrings.py`（2 项回归测试），全量单测增至 **146 / 146 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #29 — 2026-11-27 20:28–20:35

### 本轮重点（增量缓存 Unicode 崩溃修复 + `.mjs`/`.cjs` 模块 SAST 覆盖）
1. **增量缓存 Unicode 崩溃修复 (`utils/scan_cache.py`)**：将 `compute_file_cache_key()` 中的 `.encode("ascii")` 修复为 `.encode("utf-8", errors="replace")`，彻底消除 `--cache` 模式遇到中文路径时的 `UnicodeEncodeError`。
2. **现代 JS 模块扩展 (`scanners/code_security_scanner.py`)**：纳入 `.mjs` 与 `.cjs` 文件的 SAST 与污点追踪扫描。

### 验证结果
- 新增 `tests/test_v39_cache_unicode_and_mjs_sast.py`（1 项端到端回归测试），全量单测增至 **147 / 147 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #30 — 2026-11-27 21:28–21:35

### 本轮重点（Git 历史中文路径/超时加固 + `.gitignore` 模板闭环）
1. **`GitHistoryScanner.scan_history()` 加固 (`scanners/git_history_scanner.py`)**：加入 `-c core.quotepath=false`、`diff --git`/`+++ /dev/null` 状态重置及 60s 超时异常处理。
2. **`.gitignore` 生成模板补全 (`remediation/doc_generator.py`)**：与 `OG-HYG-001` 对齐，新增 `.pypirc`、`.netrc`、`*.jks`、`*.keystore`、`*.ppk`、`*.ovpn`。

### 验证结果
- 新增 `tests/test_v40_git_history_quotepath_and_docgen.py`（2 项回归测试），全量单测增至 **149 / 149 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #31 — 2026-11-27 22:28–22:36

### 本轮重点（`--staged` 暂存区门禁核心修复 + HTML 分类徽章补全）
1. **`--staged` 增量审计接线修复 (`auditor.py` + `secret_scanner.py`)**：修复 `cfg.staged_only` 未在 `_audit_local_path()` 中触发暂存区 `git diff` 过滤的缺陷，使 `pre-commit` 与 `openguard scan . --staged` 真正只拦截暂存区变更。
2. **HTML 报告分类标签对齐 (`reporters/html_reporter.py`)**：补全 `ML 模型安全`（`OG-ML-`）与 `敏感产物卫生`（`OG-HYG-`）。

### 验证结果
- 新增 `tests/test_v41_staged_only_and_html_labels.py`（2 项回归测试），全量单测增至 **151 / 151 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #32 — 2026-11-27 23:28–23:38 (`v1.5.0` 正式版本发布)

### 本轮重点（正式发布 `v1.5.0` + 缺陷台账/架构/使用文档全面对齐）
1. **版本号正式升级至 `1.5.0`**：同步更新 `openguard/__init__.py`、`pyproject.toml`、`index.html`、`README.md` 与 `CHANGELOG.md`（将 Rounds #14–#31 的稳定性加固、EU CRA/NIST SSDF 合规映射、ML Pickle 静态反汇编与 CycloneDX 1.6 AIBOM 正式归纳为 `v1.5.0` 里程碑）。
2. **评审文档与缺陷闭环台账更新**：
   - `docs/ISSUE_RESOLUTION_LOG.md` 补充 `ISS-006`–`ISS-015` 共 10 项跨版本/准确性/安全边界缺陷根因与回归验证记录；
   - `docs/ARCHITECTURE.md` 与 `docs/INSTALLATION_AND_USAGE.md` 全面升级至 `v1.5.0` 口径，补充校内 `git.hust.edu.cn` 克隆优先指引、`compliance`/`aibom`/`--no-major` 用法及 7 工具 MCP 列表；
   - 刷新 `docs/assets/openguard_badge.svg` 徽章并打上 Git Tag `v1.5.0` 双仓同步推送。

### 验证结果
- `python -m unittest discover -s tests -v`：**151 / 151 通过**；
- `node --check openguard/web/static/app.js`、`openguard scan . --offline --fail-on high`（**100.0/100 (A+)**, **Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）、`openguard doctor .`（`v1.5.0`, `ERROR=0`）与 `python examples/third_party_ci_integration.py` 全部通过。

---

## Round #33 — 2026-11-28 00:29–00:35

### 本轮重点（Markdown 合规证据列补全 + 260 样本基准与全链路回归）
1. **Markdown 报告合规证据对齐 (`reporters/markdown_reporter.py`)**：在第 9 节 EU CRA / NIST SSDF / OWASP SCVS 摘要表中补齐 `审计证据` 列，与 PDF / Web 面板信息密度一致。
2. **260 样本基准复测 (`benchmarks/run_benchmark.py`)**：实测三阶混合引擎保持 `Precision 1.0000 / Recall 1.0000 / F1 1.0000 / FPR 0.0000`（`57.56 ms`，相比纯正则基线误报率降低 `100.0%`）。

### 验证结果
- `python -m unittest discover -s tests -v`：**151 / 151 通过**；
- `node --check openguard/web/static/app.js`、自身审计 **100.0/100 (A+)**（**Quality Gate: PASSED**）、`openguard compliance . --offline --fail-on-noncompliant`（**8/8 COMPLIANT**）与 `openguard doctor .` 全部通过。

---

## Round #34 — 2026-11-28 12:56–13:02

### 核心修复与优化
1. **AI 规则与 MCP 配置跨平台/精确行号检测修复（`openguard/scanners/ai_config_scanner.py`）**：
   - 归一化 MCP 启动器可执行文件名（剥离路径前缀与 `.cmd` / `.exe` / `.bat` 后缀），确保 Windows `npx.cmd`、`bunx.exe` 与 Unix 绝对路径 `/usr/local/bin/uvx` 的未锁版本远端拉取均被 `OG-AI-004` 精准拦截；
   - 为 `_scan_mcp_config()` 的 `find_line(needle, start_line=ln)` 补充服务块起始行锚点，避免多服务 `.mcp.json` 中同名 `env` 键误报首个服务的行号；
   - 扩展 `is_ai_rule_file()` 覆盖 `.windsurf/rules/` 与 `.clinerules/` 目录下的 AI 助手规则文件。

### 验证结果
- 新增 `tests/test_v42_ai_config_mcp_paths.py`（3 项回归测试），全量单测增至 **154 / 154 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #35 — 2026-11-29 00:35–00:42

### 核心修复与优化
1. **JS/TS 污点分析守卫作用域隔离与精确路径校验修复（`openguard/scanners/js_taint_analyzer.py`）**：
   - 修复 `path_guarded` / `proto_guarded` 布尔守卫在整份文件中单向保持为 `True`、导致前一个路由的安全校验误屏蔽后续路由漏洞的漏报问题，新增 `JS_SCOPE_BOUNDARY_RE` 在路由/函数边界自动重置局部污点与守卫状态；
   - 修复通用 `startsWith(`（如 `url.startsWith("https://")`）误判为路径边界防护的问题，收紧为 `path.relative(` 或路径边界变量前缀校验（`JS_PATH_GUARD_STARTSWITH_RE`）。
2. **Python AST 污点分析关键字参数覆盖补全（`openguard/scanners/taint_analyzer.py`）**：
   - 修复 `CMD_SINKS`（`subprocess.run(args=cmd, shell=True)`）与 `PATH_SINKS`（`open(file=fpath)` / `send_file(path_or_file=...)`）使用关键字参数传参时因 `node.args` 为空被跳过的漏报缺陷。

### 验证结果
- 新增 `tests/test_v43_taint_scope_and_kwargs.py`（2 项回归测试），全量单测增至 **156 / 156 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #36 — 2026-11-29 01:35–01:41

### 核心修复与优化
1. **多生态依赖解析边界与性能加固（`openguard/scanners/dependency_parser.py`）**：
   - 在 `parse_repository()` 的 `os.walk()` 目录遍历中补充 `is_path_excluded(..., excludes)` 提前剪枝，避免扫描大型被排除目录；
   - 修复 `_parse_pyproject_toml()` 解析 `[tool.poetry.dependencies]`（如 `">=0.27.0, <1.0"`）与 `_parse_requirements_txt()` 复合版本约束时保留逗号上限片段导致 PURL（`pkg:pypi/...`）和离线 CVE 版本匹配异常的缺陷；
   - 兼容 `package-lock.json` 中 `license` 为 `{"type": "MIT"}` 字典对象时的精确 SPDX 名称提取。

### 验证结果
- 新增 `tests/test_v44_dep_parser_excludes_and_versions.py`（1 项回归测试），全量单测增至 **157 / 157 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #37 — 2026-11-29 02:35–02:41

### 核心修复与优化
1. **云原生 IaC 扫描器健壮性与覆盖面加固（`openguard/scanners/iac_scanner.py`）**：
   - 修复 `_scan_kubernetes_yaml()` 在解析 `template:` / `jobTemplate:` 值为 YAML `null`（`None`）时触发 `AttributeError: 'NoneType' object has no attribute 'get'` 的崩溃隐患；
   - 为 `_scan_docker_compose()` 补充 Docker Compose 长语法端口字典（`{"target": 5432, "published": 5432, "host_ip": "0.0.0.0"}`）公网暴露检测。
2. **SAST 目录遍历默认排除保护（`openguard/scanners/code_security_scanner.py`）**：
   - 在 `scan_directory()` 中显式过滤 `DEFAULT_EXCLUDE_DIRS`，确保即使传入空 `exclude_patterns` 也不会误扫 `.git`、`node_modules` 或 `.venv`。

### 验证结果
- 新增 `tests/test_v45_k8s_null_and_sast_excludes.py`（3 项回归测试），全量单测增至 **160 / 160 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #38 — 2026-11-29 03:35–03:41

### 核心修复与优化
1. **ML 模型反序列化绕过 Gadget 扩容（`openguard/scanners/ml_model_scanner.py`）**：
   - 在 `DANGEROUS_CALLABLES` 中增补 `builtins.open` / `__builtin__.open`、`pickle.loads` / `_pickle.loads`、`dill.loads`、`cloudpickle.loads` 与 `torch.hub.load`，拦截任意文件写入与嵌套反序列化绕过载荷。
2. **CycloneDX 1.6 AIBOM 关键字参数发现与版本锁定校验（`openguard/aibom.py`）**：
   - 支持提取 `from_pretrained(pretrained_model_name_or_path=...)` 与 `load_dataset(path=...)` 关键字参数调用；
   - 修复 `load_dataset(..., revision="main")` 被误判为已锁定（`pinned=True`）的边界问题。

### 验证结果
- 新增 `tests/test_v46_ml_gadgets_and_aibom_kwargs.py`（2 项回归测试），全量单测增至 **162 / 162 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #39 — 2026-11-29 04:35–04:41

### 核心修复与优化
1. **GitLab CI `image` 对象语法镜像标签审计（`openguard/scanners/ci_workflow_scanner.py`）**：
   - 增强 `_scan_gitlab_ci()`，识别 `image:\n  name: python:latest` 等对象缩进块形式的基础镜像声明，消除 `OG-CI-006` 在自定义 `entrypoint` 流水线中的盲区。
2. **Dockerfile 多行续行指令与混合 UID 特权用户检测（`openguard/scanners/dockerfile_scanner.py`）**：
   - 在保留首行号的前提下拼接反斜杠（`\`）多行续行指令，精确捕获跨行 `RUN curl ... \\\n | bash` 载荷（`OG-DOCKER-003`）；
   - 将 `OG-DOCKER-002` 特权用户判定从固定字符串升级为 `last_user.split(":", 1)[0] in ("root", "0")`，覆盖 `USER 0:app` 等混合写法。

### 验证结果
- 新增 `tests/test_v47_gitlab_image_dict_and_dockerfile_multiline.py`（2 项回归测试），全量单测增至 **164 / 164 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #40 — 2026-11-29 05:35–05:42

### 核心修复与优化
1. **密钥扫描默认目录剪枝加固（`openguard/scanners/secret_scanner.py`）**：
   - 在 `SecretScanner.scan_directory()` 中显式跳过 `DEFAULT_EXCLUDE_DIRS`（`.git`、`node_modules`、`.venv` 等），避免调用方传入自定义空 `exclude_patterns` 时误扫仓库元数据与第三方依赖缓存。
2. **npm 生命周期联动窃密脚本覆盖扩展（`openguard/scanners/install_script_scanner.py`）**：
   - 扩展 `NODE_LOCAL_SCRIPT_RE` 支持捕获 `./scripts/steal.sh` 等直接相对路径可执行脚本；
   - 扩展 `EXFIL_SINK_RE` 覆盖 Python `requests.post/get/put` 与 `httpx.post/get/put` 外传 Sink，确保联动 `.py` 窃密脚本触发 `OG-SUP-NPM-005`。

### 验证结果
- 新增 `tests/test_v48_secret_default_dirs_and_exfil_scripts.py`（2 项回归测试），全量单测增至 **166 / 166 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #41 — 2026-11-29 12:11–12:17

### 核心修复与优化
1. **JS/TS 多行 ES Module `import` 可达性漏报修复（`openguard/scanners/reachability_analyzer.py`）**：
   - 修复 `_extract_js_imports_and_calls()` 逐行匹配 `JS_IMPORT_RE` 导致 React/Next.js/TypeScript 项目中多行解构导入（`import {\n  createFromFetch,\n  decodeReply\n} from 'react-server-dom-webpack/client'`）被完全漏检、从而在 VEX 研判中被误标记为 `unreachable`（`not_affected`）的漏报缺陷；
   - 同步增强 `JS_IMPORT_RE` 支持 `import type`、`import * as ns` 与动态 `import('...')` 并精确映射跨行起始行号。

### 验证结果
- 新增 `tests/test_v49_multiline_js_reachability.py`（1 项回归测试），全量单测增至 **167 / 167 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #42 — 2026-11-29 12:52–12:58

### 核心修复与优化
1. **自定义策略 `/**/` Glob 零层子目录匹配修复（`openguard/scanners/policy_engine.py`）**：
   - 新增 `_match_glob()` 辅助函数处理 `/**/` 模式（如 `src/**/*.py` 同步兼容 `src/app.py`），修复自定义 YAML SAST 规则 `paths` / `exclude_paths` 在零层嵌套目录失效的边界问题。
2. **治理检查 `OG-GOV-008` 目录剪枝性能优化（`openguard/scanners/governance_checker.py`）**：
   - 将 `root.rglob("*")` 替换为按 `DEFAULT_EXCLUDE_DIRS` 提前剪枝的 `os.walk()` 并命中即退出，消除大型仓库遍历 `node_modules`/`.venv` 的性能瓶颈。

### 验证结果
- 新增 `tests/test_v50_policy_glob_and_gov_walk.py`（2 项回归测试），全量单测增至 **169 / 169 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #43 — 2026-11-29 13:22–13:28

### 核心修复与优化
1. **SBOM Diff 多组件 `affects` 全量索引与 `specVersion` 数值比较（`openguard/sbom_tools.py`）**：
   - 修复 `diff_cyclonedx_sboms()` 仅读取 `affects[0]` 导致同一 CVE 影响多个组件时漏报第 2+ 个组件的问题；
   - 将 `score_sbom_quality()` 的 `specVersion` 版本对比由字典序升级为数值元组，避免 `"1.10" < "1.4"` 误判。
2. **SLSA v1.0 证明防摘要剥离篡改校验（`openguard/reporters/slsa_provenance.py`）**：
   - 修复 `verify_slsa_provenance()` 在非 `#` 文件 subject 缺失 `digest.sha256` 时静默跳过校验的绕过隐患。

### 验证结果
- 新增 `tests/test_v51_sbom_multi_affects_and_slsa_digest.py`（2 项回归测试），全量单测增至 **171 / 171 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #44 — 2026-11-29 13:52–13:58

### 核心修复与优化
1. **Baseline 跨平台指纹与 `diff.noprefix` 兼容加固（`openguard/baseline.py`）**：
   - `fingerprint_secret()` 与 `fingerprint_sast()` 统一将 `file_path` 归一化为 POSIX `/` 路径，确保 Windows 本地生成的基线与 Linux GitLab CI 完全一致；
   - `get_git_diff_added_lines()` 显式传参 `-c diff.noprefix=false` 并拦截 `-` 开头的 `base_ref` 参数注入。
2. **PyPI PEP-503 等价包名自动升级与防降级保护（`openguard/remediation/dep_remediator.py`）**：
   - 新增 `_norm_pkg()` 将 PyPI 包名按 PEP 503 归一化（`[-_.]+` -> `-`），并在 `requirements.txt` 与 `pyproject.toml` 升级路径中增加 `old_ver >= fixed` 防降级保护。

### 验证结果
- 新增 `tests/test_v52_baseline_cross_platform_and_dep_pep503.py`（3 项回归测试），全量单测增至 **174 / 174 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #45 — 2026-11-29 14:22–14:28

### 核心修复与优化
1. **SARIF 2.1.0 URI 跨平台标准化（`openguard/reporters/sarif_sbom_reporter.py`）**：
   - 新增 `_sarif_uri()` 统一输出 RFC 3986 POSIX `/` 路径，并采用 `rsplit(":", 1)` 仅剥离纯数字行号后缀，防止 Windows 盘符（`C:\...`）被截断。
2. **CycloneDX 1.5 多版本 `bom-ref` 精确索引与空 `purl` 清理（`openguard/reporters/sarif_sbom_reporter.py`）**：
   - `render_cyclonedx()` 按 `(ecosystem, name, version)` 三元组优先匹配漏洞 `affects.ref`，并仅在 `comp.purl` 非空时写入 `"purl"` 字段。

### 验证结果
- 新增 `tests/test_v53_sarif_uri_and_cyclonedx_refs.py`（2 项回归测试），全量单测增至 **176 / 176 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #46 — 2026-11-29 14:52–14:58

### 核心修复与优化
1. **SPDX 复合 `AND` / `OR` 许可证表达式精确评估（`openguard/scanners/license_analyzer.py`）**：
   - 新增 `_strip_outer_parens()` 与括号感知的顶层分割器 `_split_spdx_op()`，遵循 SPDX `AND` 优先于 `OR` 的语义；
   - `LicenseAnalyzer._check_pair()` 对 `AND` 合取取最严格风险（如 `MIT AND GPL-3.0` 判定 `INCOMPATIBLE`），对 `OR` 析取取最宽松选项（如 `LGPL-3.0 OR GPL-3.0` 判定 `REVIEW_REQUIRED`，`MIT OR (Apache-2.0 AND GPL-3.0)` 判定 `COMPATIBLE`）。

### 验证结果
- 新增 `tests/test_v54_spdx_compound_and_or_licenses.py`（2 项回归测试），全量单测增至 **178 / 178 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #47 — 2026-11-29 15:22–15:28

### 核心修复与优化
1. **漏洞扫描版本解析与 Monorepo 多版本去重修复（`openguard/scanners/vuln_scanner.py`）**：
   - `_safe_parse_version()` 拒绝 `<` / `!=` 开头约束，避免将版本上界误判为实际安装版本；`_query_osv_batch()` 剥离复合版本尾部并跳过上界约束；
   - `VulnScanner.scan_components()` 将去重键扩展为 `(id, ecosystem, pkg_norm, version)`，确保 Monorepo 内同包多受影响版本均可检出，同时支持 PyPI PEP-503 归一化。

### 验证结果
- 新增 `tests/test_v55_vuln_scanner_versions_and_monorepo.py`（2 项回归测试），全量单测增至 **180 / 180 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #48 — 2026-11-29 15:52–15:58

### 核心修复与优化
1. **`.openguardignore` 路径前缀误跳过漏报修复（`openguard/config.py`）**：
   - 修复 `is_path_excluded()` 中 `norm.startswith(pat.rstrip("*"))` 导致 `src/v1` 误跳过 `src/v10/handler.py`、`src/v1_backup.py` 的边界漏洞，改为按 `/**`、`/*` 与精确目录边界（`pat + "/"`）匹配。
2. **`--diff` / `--staged` 增量过滤路径归一化（`openguard/auditor.py`）**：
   - 将 SAST 与依赖漏洞增量过滤时的 `file_path` / `source_file` 统一转换为 POSIX `/` 路径，保障 Windows 与 Linux CI 一致性。

### 验证结果
- 新增 `tests/test_v56_config_exclude_and_diff_paths.py`（1 项回归测试），全量单测增至 **181 / 181 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #49 — 2026-11-29 16:22–16:29

### 核心修复与优化
1. **Python 密钥自动修复 AST 导入定位与路径穿越防护（`openguard/remediation/secret_remediator.py`）**：
   - 新增 `_find_python_import_insert_line()`，利用 `ast.parse()` 跳过多行模块 Docstring 与 `from __future__ import ...` 后再插入 `import os`，彻底消除修复后代码出现 `SyntaxError` 的风险；
   - 增加 `(root / rel_path).resolve().is_relative_to(root)` 防护，拦截异常报告中的 `../` 路径穿越写入。

### 验证结果
- 新增 `tests/test_v57_secret_remediator_future_import_and_traversal.py`（1 项回归测试），全量单测增至 **182 / 182 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #50 — 2026-11-29 16:59–17:05

### 核心修复与优化
1. **Web `/api/triage/ignore` 点文件前导字符截断与多语言注释语法修复（`openguard/web/app.py`）**：
   - 将 `req.file_path.replace("\\", "/").lstrip("./")` 替换为 `fpath.relative_to(root).as_posix()`，避免 `.github/workflows/...`、`.env` 被错误截断为 `github/workflows/...`、`env`；
   - 扩展内联忽略注释适配 `.mjs`/`.cjs`/`.mts`/`.cts`/C/C++/C#/Kotlin/Swift/Scala/PHP（`//`）与 HTML/XML/Markdown（`<!-- -->`）。

### 验证结果
- 新增 `tests/test_v58_triage_ignore_dotfiles_and_exts.py`（1 项回归测试），全量单测增至 **183 / 183 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #51 — 2026-11-29 17:22–17:29

### 核心修复与优化
1. **Markdown 表格单元格防破坏转义（`openguard/reporters/markdown_reporter.py`）**：
   - 新增 `_md_cell()` 统一转义 `|` 为 `\\|` 并折叠换行符，确保含 `curl | bash` 或多行 OSV 摘要的报告/PR 评论在 GitHub 与 GitLab 上渲染完整。
2. **增量缓存配置指纹完善（`openguard/utils/scan_cache.py`）**：
   - 将 `max_file_size_kb` 纳入 `compute_config_fingerprint()` 计算，避免阈值调大后命中旧缓存。

### 验证结果
- 新增 `tests/test_v59_markdown_table_escape_and_cache_fp.py`（2 项回归测试），全量单测增至 **185 / 185 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #52 — 2026-11-29 17:52–17:59

### 核心修复与优化
1. **HTML 报告内联脚本转义与空修复版本兜底（`openguard/reporters/html_reporter.py`）**：
   - 将 `OG_META` JSON 中的 `</` 转义为 `<\\/`，防止特殊 `scan_id` 破坏 `<script>` 标签；
   - 为空 `fixed_version` 补充“待上游发布”占位提示。
2. **SVG 徽章 XML 安全转义（`openguard/reporters/badge_generator.py`）**：
   - 使用 `html.escape(..., quote=True)` 转义 `grade`，确保生成的 SVG 始终可通过严格 XML 解析。

### 验证结果
- 新增 `tests/test_v60_html_script_escape_and_badge_xml.py`（2 项回归测试），全量单测增至 **187 / 187 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #53 — 2026-11-29 18:22–18:29

### 核心修复与优化
1. **Python AST `os.environ.get()` 多层属性链解析修复（`openguard/utils/ast_analyzer.py`）**：
   - 修复 `visit_Call()` 仅解包一层 `ast.Attribute` 导致 `os.environ.get(...)` 被识别为 `get`、未能标记 `is_env_lookup=True` 与 `env_lookup` 标签的缺陷，改为完整还原点分调用链并同步修复 `assign:` 标签去重。

### 验证结果
- 新增 `tests/test_v61_ast_analyzer_environ_get.py`（1 项回归测试），全量单测增至 **188 / 188 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #54 — 2026-11-29 18:52–18:59

### 核心修复与优化
1. **Git 历史扫描 `diff.noprefix` 兼容与无 Git 环境兜底（`openguard/scanners/git_history_scanner.py`）**：
   - `scan_history()` 显式传入 `-c diff.noprefix=false`，防止全局 Git 配置开启 `diff.noprefix` 时历史幽灵密钥漏报；
   - `get_git_metadata()` 增加 `try/except` 与超时保护，容器/精简环境缺失 `git` 时安全返回 `(None, None)`。
2. **代码行数统计扩展名扩容（`openguard/utils/loc_counter.py`）**：
   - `LANGUAGE_MAP` 新增 `.mjs`/`.cjs`/`.mts`/`.cts`/`.cc`/`.hpp` 支持。

### 验证结果
- 新增 `tests/test_v62_git_history_noprefix_and_loc_exts.py`（3 项回归测试），全量单测增至 **191 / 191 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #55 — 2026-11-29 19:22–19:29

### 核心修复与优化
1. **PDF 报告控制字符清洗与 TTC 字体加载加固（`openguard/reporters/pdf_reporter.py`）**：
   - 新增 `_XML_INVALID_CTRL_RE` 在 `Paragraph` 渲染前清洗 `\x00`、`\x1b` 等控制字符，避免含终端转义序列的代码片段导致 PDF 生成失败；
   - `_ensure_cjk_font()` 为 `.ttc` TrueType Collection 字体显式传入 `subfontIndex=0`，兼容 Linux `wqy-zenhei.ttc` / `NotoSansCJK-Regular.ttc` 与 macOS `PingFang.ttc`。

### 验证结果
- 新增 `tests/test_v63_pdf_reporter_control_chars.py`（1 项回归测试），全量单测增至 **192 / 192 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #56 — 2026-11-29 19:52–19:59

### 核心修复与优化
1. **MCP Server JSON-RPC 2.0 协议边界校验加固（`openguard/mcp_server.py`）**：
   - `handle_jsonrpc_request()` 新增非 `dict` 请求返回 `-32600`、缺失 `method` 返回 `-32600`、无 `id` 通知静默返回 `None` 及 `tools/call` 非对象 `arguments` 返回 `-32602`；
   - `check_package_safety` 统一安全解包 `Severity` 枚举值，确保 `BLOCK` 判定在各 Python 版本下稳定触发。

### 验证结果
- 新增 `tests/test_v64_mcp_jsonrpc_edge_cases.py`（2 项回归测试），全量单测增至 **194 / 194 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `ERROR=0`。

---

## Round #57 — 2026-11-29 20:56–21:06

### 核心修复与优化
1. **DX 仓库探测与 GitLab CI / 权限异常容错加固（`openguard/dx.py`）**：
   - `detect_repo_stack()` 新增 `.gitlab-ci.yml` -> `"GitLab CI"` 生态识别与 `.pre-commit-config.yml` 识别，并对目录遍历 `iterdir()` 增加 `OSError`/`PermissionError` 容错；
   - `run_doctor()` 扩展识别 `.gitlab/CODEOWNERS` 与 `docs/CODEOWNERS` 治理文件。

### 验证结果
- 新增 `tests/test_v65_dx_gitlab_and_edge_cases.py`（3 项回归测试），全量单测增至 **197 / 197 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #58 — 2026-11-29 21:22–21:27

### 核心修复与优化
1. **CI/CD 流水线管道执行检测增强与越界路径容错（`openguard/scanners/ci_workflow_scanner.py`）**：
   - 增强 `PIPE_TO_SHELL_RE` 正则覆盖，补充检出 GitHub Actions / GitLab CI 中 `| sudo bash`、`| env ash`、`| /bin/sh` 等特权/绝对路径/Alpine Shell 管道执行绕过；
   - 为 `.github/workflows` 遍历增加 `OSError` 容错，并为 `os.walk()` 符号链接越界 `relative_to()` 增加 `ValueError` 防护。

### 验证结果
- 新增 `tests/test_v66_ci_pipe_to_shell_and_symlink.py`（2 项回归测试），全量单测增至 **199 / 199 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #59 — 2026-11-29 22:10–22:15

### 核心修复与优化
1. **Dockerfile / IaC 扫描器管道执行检测增强与越界路径容错（`openguard/scanners/dockerfile_scanner.py` & `openguard/scanners/iac_scanner.py`）**：
   - 增强 `dockerfile_scanner.PIPE_SHELL_RE` 正则覆盖，补充检出 `| sudo bash`、`| /bin/sh`、`| env ash`、`| python3` 等管道执行绕过；
   - 为 `DockerfileScanner` 与 `IaCScanner` 的 `os.walk()` 及 `scan_file()` 补充 `relative_to()` 越界 `ValueError` 防护，防止符号链接指向仓库外路径时扫描崩溃。

### 验证结果
- 新增 `tests/test_v67_docker_iac_pipe_and_symlink.py`（2 项回归测试），全量单测增至 **201 / 201 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #60 — 2026-11-29 22:40–22:45

### 核心修复与优化
1. **Python 3.10 安装依赖对齐与依赖解析越界路径容错（`requirements.txt` & `openguard/scanners/dependency_parser.py`）**：
   - 在 `requirements.txt` 同步补充 `tomli>=2.0.1; python_version < '3.11'`，与 `pyproject.toml` 保持一致，保障 Python 3.10 环境通过 `pip install -r requirements.txt && pip install -e . --no-build-isolation --no-deps` 开箱即用；
   - 为 `DependencyParser.parse_repository()` 的 `os.walk()` 补充 `relative_to()` 越界 `ValueError` 防护，防止外部符号链接导致依赖/SBOM 解析崩溃。

### 验证结果
- 新增 `tests/test_v68_requirements_markers_and_dep_symlink.py`（2 项回归测试），全量单测增至 **203 / 203 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #61 — 2026-11-29 23:10–23:15

### 核心修复与优化
1. **AI/MCP 配置与 ML 模型扫描器命令绕过检测及越界路径容错（`openguard/scanners/ai_config_scanner.py` & `openguard/scanners/ml_model_scanner.py`）**：
   - 增强 `MCP_DANGEROUS_CMD_RE` 正则覆盖，补充检出 `.mcp.json` 中 `| sudo bash`、`| /usr/bin/python3`、`dash/ash -c` 等投毒命令；
   - 为 `AIConfigSecurityScanner` 与 `MLModelScanner` 的 `os.walk()` 及 `scan_file()` 补充 `relative_to()` 越界 `ValueError` 防护。

### 验证结果
- 新增 `tests/test_v69_ai_ml_scanner_hardening.py`（2 项回归测试），全量单测增至 **205 / 205 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #62 — 2026-11-29 23:40–23:47

### 核心修复与优化
1. **恶意安装脚本管道绕过检测、现代 TS SAST 扩展名及越界路径容错（`openguard/scanners/install_script_scanner.py` & `openguard/scanners/code_security_scanner.py`）**：
   - 增强 `OG-SUP-NPM-001` 正则覆盖，补充检出 npm 生命周期脚本中 `| sudo bash`、`| /usr/bin/python3`、`dash`/`ash` 等管道执行绕过；
   - 在 `CodeSecurityScanner.scan_directory()` 与 `scan_content()` 同步补充 `.mts` / `.cts` 现代 TypeScript 扩展名 SAST 扫描支持，并为 `InstallScriptScanner` 与 `CodeSecurityScanner` 补充符号链接越界 `relative_to()` `ValueError` 防护。

### 验证结果
- 新增 `tests/test_v70_install_and_sast_hardening.py`（2 项回归测试），全量单测增至 **207 / 207 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #63 — 2026-11-30 00:21–00:27

### 对标产品与可取之处
- **Checkov / Trivy-Config**（云原生 IaC 与容器编排安全审计）：针对 Docker Compose 不仅检查 `privileged: true` 与 `docker.sock` 挂载，还系统检出宿主机进程/IPC 命名空间共享（`pid: host`、`ipc: host`）及高危 Linux 内核能力授予（`cap_add` 含 `SYS_ADMIN`/`ALL`/`NET_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`）；针对 Kubernetes Workload 检出通过 `hostPath` 挂载宿主机敏感路径（`/var/run/docker.sock`、`/`、`/etc`、`/root`）造成的节点逃逸风险。

### 核心修复与优化
1. **Docker Compose 与 Kubernetes 云原生 IaC 审计增强（`openguard/scanners/iac_scanner.py`）**：
   - `_scan_docker_compose()` 新增 `pid: host` / `ipc: host` 检测（`OG-IAC-003`）及 `cap_add` 高危内核权限检测（`OG-IAC-001`）；
   - `_scan_kubernetes_yaml()` 新增敏感 `hostPath` 挂载检测（`OG-IAC-002`，`docker.sock` 为 `CRITICAL`，`/`/`/etc`/`/root`/`/var/run` 为 `HIGH`）。

### 验证结果
- 新增 `tests/test_v71_iac_checkov_capabilities_and_hostpath.py`（2 项回归测试），全量单测增至 **209 / 209 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #64 — 2026-11-30 00:51–00:56

### 对标产品与可取之处
- **Zizmor / OpenSSF Scorecard**（GitHub Actions 供应链静态安全审计）：不仅检查常规 `issue`/`pull_request` 标题正文表达式注入，还覆盖 `pull_request.head.ref/label`、`workflow_run.head_branch/head_commit.message` 与 `workflow_dispatch` `inputs.*` 等外部可控上下文；同时对 `uses: docker://...:latest` 或未指定标签的容器 Action 强制告警，防止上游可变镜像投毒。

### 核心修复与优化
1. **GitHub Actions 表达式注入与 Docker Action 锁定检测增强（`openguard/scanners/ci_workflow_scanner.py`）**：
   - 扩展 `SCRIPT_INJECTION_RE` 覆盖 `pull_request.head.ref/label`、`workflow_run.head_branch/head_commit.message` 及 `inputs.*` 表达式注入（`OG-CI-004`）；
   - 新增 `uses: docker://...:latest` 与未指定标签容器 Action 的可变镜像告警（`OG-CI-006`）。

### 验证结果
- 新增 `tests/test_v72_ci_zizmor_docker_and_injection.py`（1 项回归测试），全量单测增至 **210 / 210 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #65 — 2026-11-30 01:21–01:29

### 对标产品与可取之处
- **Gitleaks / TruffleHog**（高信号前缀锚定凭据检测）：除 GitHub / AWS / OpenAI / GitLab PAT 外，现代 CI/CD 与云原生密钥管理平台高频使用强前缀锚定的服务令牌（如 GitLab Runner 认证令牌 `glrt-`、Doppler 配置令牌 `dp.st./dp.pt./dp.ct.` 与 HashiCorp Vault 服务/批处理令牌 `hvs./hvb.`），此类规则结构清晰、配合信息熵阈值可实现极低误报的高危凭据拦截。

### 核心修复与优化
1. **高信号凭据检测规则扩充（`openguard/scanners/secret_rules.py`）**：
   - 新增 `OG-SEC-051`（GitLab Runner Registration / Auth Token `glrt-`）、`OG-SEC-052`（Doppler Token `dp.st./dp.pt./dp.ct.`）与 `OG-SEC-053`（HashiCorp Vault Token `hvs./hvb.`），内置规则库扩充至 57 条。

### 验证结果
- 新增 `tests/test_v73_gitleaks_trufflehog_tokens.py`（1 项回归测试），全量单测增至 **211 / 211 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #66 — 2026-11-30 01:51–01:56

### 对标产品与可取之处
- **Semgrep / Bandit / GuardDog**（Python 不安全反序列化 SAST 审计）：除标准库 `pickle.loads/load`、`marshal.loads` 与 `yaml.load` 外，实际 AI/Web 项目常使用 `dill`、`cloudpickle`、`jsonpickle`、`joblib.load` 及 `yaml.unsafe_load` 等具备任意代码执行能力的反序列化入口，统一纳管可显著消除 CWE-502 盲区。

### 核心修复与优化
1. **Python 不安全反序列化 SAST 规则扩展（`openguard/scanners/code_security_scanner.py`）**：
   - 在 `_scan_python_ast()` 中扩展 `OG-SAST-PY-002` 覆盖 `dill.loads/load`、`cloudpickle.loads/load`、`jsonpickle.decode` 与 `joblib.load`；
   - 扩展 `OG-SAST-PY-003` 覆盖 `yaml.unsafe_load()`。

### 验证结果
- 新增 `tests/test_v74_semgrep_deserialization_sinks.py`（1 项回归测试），全量单测增至 **212 / 212 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #67 — 2026-11-30 10:37–10:43

### 对标产品与可取之处
- **Socket.dev / Snyk**（Lockfile 供应链投毒防护）：不仅审计 npm v2/v3 `package-lock.json` 的 `packages` 区块，还应递归审计遗留 v1 `dependencies` 区块中的 `http://`、`git://`、`git+http://` 明文非加密传输源与缺失/弱 `sha1` 完整性校验。

### 核心修复与优化
1. **`package-lock.json` v1 锁文件与明文 Git 源投毒检测增强（`openguard/scanners/install_script_scanner.py`）**：
   - 增强 `_scan_package_lock_integrity()` 递归审计 npm v1 `dependencies` 锁文件条目；
   - 新增 `git://` 与 `git+http://` 明文 Git 传输依赖源告警（`OG-SUP-LOCK-001`）。

### 验证结果
- 新增 `tests/test_v75_lockfile_v1_and_insecure_git.py`（1 项回归测试），全量单测增至 **213 / 213 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #68 — 2026-11-30 10:53–10:59

### 对标产品与可取之处
- **OpenSSF Scorecard**（`Security-Policy`、`CI-Tests` 与社区治理文档规范）：识别 `.gitlab/` 与 `docs/` 下的 `SECURITY.md`/`CONTRIBUTING.md`，避免空 `.github/workflows/` 目录被误判为已配置自动化 CI，并覆盖 Go (`*_test.go`) 与现代 TS/React (`*.test.ts`/`*.spec.js`/`*.test.tsx`/`*.spec.tsx`) 测试命名约定。

### 核心修复与优化
1. **工程治理体检与多语言测试识别对齐（`openguard/scanners/governance_checker.py`）**：
   - `OG-GOV-003` / `OG-GOV-005` 扩展识别 `.gitlab/` 与 `docs/` 目录下的 `CONTRIBUTING.md`、`SECURITY.md`（含小写 `security.md`）；
   - `OG-GOV-008` 补充 Go 与 TS/React 测试文件识别，`OG-GOV-009` 修复空 `.github/workflows/` 目录误判为已配置 CI 的缺陷，并为 `OG-GOV-010` 补充符号链接越界 `ValueError` 防护。

### 验证结果
- 新增 `tests/test_v76_governance_scorecard_alignment.py`（1 项回归测试），全量单测增至 **214 / 214 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #69 — 2026-11-30 11:13–11:19

### 对标产品与可取之处
- **Interlynk sbomqs / Trivy**（CycloneDX 1.5+ SBOM 质量评分与漂移对比）：兼容 CycloneDX 1.5 `metadata.tools.components/services` 对象结构并校验非空，聚合组件多条 `licenses` 声明，并对 `MIT OR GPL-3.0-only` 析取双许可精准区分真实 Copyleft 风险与安全可选分支。

### 核心修复与优化
1. **CycloneDX SBOM 质量评分与漂移对比优化（`openguard/sbom_tools.py`）**：
   - 修复 `_is_copyleft()` 对 `MIT OR GPL-3.0-only` 双许可的误报，并增强 `_extract_comp_license()` 聚合组件多条 `licenses` 声明；
   - 增强 `score_sbom_quality()` `NTIA-2` 校验（识别 CycloneDX 1.5 `tools.components/services` 空对象与 `authors`），并对 `render_sbom_diff_markdown()` 漏洞描述中的换行与 `|` 进行安全转义。

### 验证结果
- 新增 `tests/test_v77_sbom_tools_sbomqs_alignment.py`（2 项回归测试），全量单测增至 **216 / 216 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #70 — 2026-11-30 11:33–11:38

### 对标产品与可取之处
- **Socket.dev / Trivy / OSV-Scanner**（Call-Graph 符号级 CVE 可达性分析）：支持现代 TypeScript ESM/CJS 扩展名（`.mts` / `.cts`）及 `export { ... } from '...'` / `export * from '...'` barrel 重导出识别，同时完善 PyPI 分发包名与导入模块名别名映射（`python-dateutil`、`pyopenssl`、`python-magic`、`protobuf`、`attrs`）。

### 核心修复与优化
1. **CVE 可达性分析覆盖与越界容错增强（`openguard/scanners/reachability_analyzer.py`）**：
   - 补充 `.mts` / `.cts` 文件及 `export ... from '...'` 重导出解析，扩充 5 组 PyPI 导入别名映射；
   - 为 `collect_imports_and_calls()` 补充符号链接越界 `relative_to()` `ValueError` 防护。

### 验证结果
- 新增 `tests/test_v78_reachability_mts_aliases_reexport.py`（2 项回归测试），全量单测增至 **218 / 218 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #71 — 2026-11-30 11:54–11:59

### 对标产品与可取之处
- **Protect AI ModelScan / Trail of Bits Fickling**（ML 模型序列化供应链静态检测）：除 `.pkl`/`.pt`/`.pth` 外，NumPy `.npy`（含 `|O` 对象数组）与 `.npz` 归档在反序列化时同样会触发 Pickle VM 执行；同时攻击者常在协议 0 Pickle 流末尾追加填充字节绕过尾部 `.` 检测，或使用 `shutil`、`code`、`pdb`、`asyncio.subprocess`、`torch.storage._load_from_bytes`、`joblib.load`、`keras.models.load_model` 等冷门执行原语。

### 核心修复与优化
1. **ML 模型 `.npy`/`.npz` 扫描与反绕过检测（`openguard/scanners/ml_model_scanner.py`）**：
   - 新增纯标准库 `_extract_npy_pickle_payload()` 解析 NumPy `.npy` v1/v2/v3 头部并提取 `|O` 对象数组 Pickle 载荷，将 `ML_MODEL_EXTS` 扩展至 `.npy` 与 `.npz`（ZIP 归档内 `.npy` 成员）；
   - 修复 `_looks_like_pickle_stream()` 对协议 0 末尾追加超过 16 字节填充导致 `.` 判定失效的绕过缺陷，补充协议 1 (`0x80 0x01`) 与 `i`（`INST`）起始识别，并扩充 `DANGEROUS_MODULES` / `DANGEROUS_CALLABLES` 覆盖 `shutil`、`code`、`pdb`、`asyncio.subprocess`、`torch.load`、`torch.storage._load_from_bytes`、`joblib.load`、`keras.models.load_model` 等高危原语。

### 验证结果
- 新增 `tests/test_v79_ml_model_modelscan_npy_evasion.py`（4 项回归测试），全量单测增至 **222 / 222 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #72 — 2026-11-30 12:13–12:17

### 对标产品与可取之处
- **Hadolint / Trivy-Config / Checkov**（容器镜像构建最小权限与攻击面收敛）：在 `Dockerfile` 静态审计中拦截 `RUN sudo`（Hadolint DL3004 / Trivy AVD-DS-0010）、`chmod 777`/`a+rwx` 任意用户可写权限（Trivy AVD-DS-0012 / Checkov CKV_DOCKER_4）以及暴露 SSH/Telnet/RDP 管理端口 `22/23/3389`（Hadolint DL3011 / Trivy AVD-DS-0006）。

### 核心修复与优化
1. **Dockerfile 容器权限与端口暴露审计增强（`openguard/scanners/dockerfile_scanner.py`）**：
   - 新增 `OG-DOCKER-007`（`RUN` 中使用 `sudo` 违规）、`OG-DOCKER-008`（`chmod 777`/`a+rwx`/`o+w` 过度权限）与 `OG-DOCKER-009`（`EXPOSE 22/23/3389` 高危远程管理端口暴露）。

### 验证结果
- 新增 `tests/test_v80_dockerfile_hadolint_trivy_rules.py`（2 项回归测试），全量单测增至 **224 / 224 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #73 — 2026-11-30 12:33–12:38

### 对标产品与可取之处
- **Semgrep Taint / GitHub CodeQL**（Python 过程内污点数据流追踪）：支持元组/列表解包赋值逐元素污点精确传播（不误伤同句安全常量），兼容 `flask.request.*` / `request.path_params` / `request.body` / `request.query`、关键字参数 `execute(sql=...)` 与 `asyncio.create_subprocess_shell()`，并覆盖 `jinja2.Template`/`eval`/`exec` SSTI/代码注入 Sink（`CWE-94`）。

### 核心修复与优化
1. **Python AST 污点传播与代码注入/SSTI 检测增强（`openguard/scanners/taint_analyzer.py`）**：
   - 新增 `_assign_target_taint()` 支持元组/列表解包逐元素传播；
   - 扩充 `TAINT_SOURCE_ATTR_ROOTS`/`TAINT_SOURCE_CALLS`、`OG-TAINT-PY-001` 关键字 SQL 参数、`OG-TAINT-PY-002` `asyncio.create_subprocess_shell`，并新增 `OG-TAINT-PY-005`（`CWE-94` 代码注入/SSTI）。

### 验证结果
- 新增 `tests/test_v81_python_taint_semgrep_codeql.py`（3 项回归测试），全量单测增至 **227 / 227 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #74 — 2026-11-30 12:53–13:03

### 对标产品与可取之处
- **Semgrep JS / GitHub CodeQL**（现代 JS/TS 全栈污点分析与低误报 SSRF 判定）：支持 Next.js App Router（`req.nextUrl.searchParams.get`、箭头函数导出路由边界）与 Koa（`ctx.query`/`ctx.request.body`），覆盖 `spawn(..., { shell: true })`、`dangerouslySetInnerHTML`、`eval`/`new Function`/`vm.runIn*Context`，并消除 `searchParams.get(` / `URLSearchParams(` 词边界匹配失效与同源相对路径 `fetch('/api/...')` SSRF 误报。

### 核心修复与优化
1. **JS/TS 跨语句污点分析与 React/Next.js 覆盖增强（`openguard/scanners/js_taint_analyzer.py`）**：
   - 修复 `JS_TAINT_SOURCE_RE` 在 `searchParams.get(` 与 `URLSearchParams(` 后误加 `\b` 导致失配的缺陷，并为 `OG-TAINT-JS-003` 新增同源相对路径字面量（如 `` `/api/...` ``）SSRF 误报过滤；
   - 扩展 `OG-TAINT-JS-001`（`spawn`/`spawnSync`/`execFile(..., { shell: true })`）、`OG-TAINT-JS-002`（`dangerouslySetInnerHTML`/`outerHTML`/`insertAdjacentHTML`）、`OG-TAINT-JS-004`（`fs.promises.*`/`res.sendFile`），并新增 `OG-TAINT-JS-006`（`CWE-94`，`eval`/`new Function`/`vm.runIn*Context`）。

### 验证结果
- 新增 `tests/test_v82_js_taint_nextjs_shell_eval.py`（3 项回归测试），全量单测增至 **230 / 230 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #75 — 2026-11-30 13:13–13:17

### 对标产品与可取之处
- **Socket.dev / Datadog GuardDog**（多包管理器锁文件完整性与安装钩子投毒检测）：将锁文件降级/明文源审计从 `package-lock.json` 扩展至 `yarn.lock` 与 `pnpm-lock.yaml`（拦截 `http://`、`git://`、`git+http://` 与弱 `sha1-` 校验），并在 `setup.py` AST 中补充 `subprocess.check_call`/`check_output`、`ctypes.CDLL`、`__import__`、`compile` 识别。

### 核心修复与优化
1. **锁文件投毒与 `setup.py` 原语检测增强（`openguard/scanners/install_script_scanner.py`）**：
   - 新增 `_scan_text_lockfile_integrity()` 审计 `yarn.lock` 与 `pnpm-lock.yaml` 明文传输源（`OG-SUP-LOCK-001`）与弱 `sha1-` 完整性摘要（`OG-SUP-LOCK-002`）；
   - 在 `_scan_setup_py()` 扩充 `subprocess.check_call`/`check_output`、`ctypes.CDLL`、`__import__`、`compile` 高危安装期调用。

### 验证结果
- 新增 `tests/test_v83_lockfile_yarn_pnpm_and_setup.py`（2 项回归测试），全量单测增至 **232 / 232 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #76 — 2026-11-30 13:33–13:37

### 对标产品与可取之处
- **Gitleaks / TruffleHog**（高信号前缀凭据规则）：补充现代 Python 包发布凭据（PyPI `pypi-AgE...`）、可观测性服务令牌（Grafana `glsa_...`）与 API 平台密钥（Postman `PMAK-...`），确保高准确度、零误报拦截。

### 核心修复与优化
1. **包仓库与监控/API 平台高信号凭据规则扩展（`openguard/scanners/secret_rules.py`）**：
   - 新增 `OG-SEC-054`（PyPI API Token `pypi-AgE...`）、`OG-SEC-055`（Grafana Service Account Token `glsa_...`）与 `OG-SEC-056`（Postman API Key `PMAK-...`），内置规则库扩充至 60 条。

### 验证结果
- 新增 `tests/test_v84_gitleaks_pypi_grafana_postman.py`（1 项回归测试），全量单测增至 **233 / 233 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #77 — 2026-11-30 13:53–13:58

### 对标产品与可取之处
- **Zizmor / OpenSSF Scorecard**（CI/CD 供应链与执行器安全治理）：检测 `runs-on: self-hosted` 持久化自托管 Runner 暴露风险（防止外部 PR 接管宿主机与内网横向移动），扩展 GitHub Actions 表达式注入与构建日志 `secrets` 泄露模式覆盖。

### 核心修复与优化
1. **GitHub Actions 自托管 Runner 与表达式/密钥泄露检测增强（`openguard/scanners/ci_workflow_scanner.py`）**：
   - 新增 `OG-CI-009`（检出 `runs-on: self-hosted` / `[self-hosted, ...]` 持久化执行器暴露风险）；
   - 扩展 `OG-CI-004` 表达式注入覆盖 `review_comment.body`、`release.name/body/tag_name`、`pull_request.head.repo.full_name` 与 `workflow_run.head_repository.full_name`，并扩展 `OG-CI-008` 覆盖 `echo ${{ secrets.* }}` 与 `env | curl/wget/xxd`。

### 验证结果
- 新增 `tests/test_v85_ci_zizmor_self_hosted_and_injection.py`（1 项回归测试），全量单测增至 **234 / 234 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #78 — 2026-11-30 14:13–14:17

### 对标产品与可取之处
- **Checkov / Trivy-Config**（云原生 Kubernetes & Terraform 细粒度权限审计）：审计 Kubernetes `ephemeralContainers` 与 `securityContext.capabilities.add` 高危内核权限（Checkov CKV_K8S_25 / Trivy KSV022），并覆盖 Terraform 独立 `aws_security_group_rule` (`type = "ingress"`) 的全网暴露规则（Checkov CKV_AWS_24 / Trivy AVD-AWS-0107）。

### 核心修复与优化
1. **Kubernetes 内核权限与 Terraform 独立安全组规则审计增强（`openguard/scanners/iac_scanner.py`）**：
   - 在 `_scan_kubernetes_yaml()` 补充审计 `ephemeralContainers` 及容器 `securityContext.capabilities.add` 高危内核权限（`ALL`/`SYS_ADMIN`/`NET_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`，`OG-IAC-004`）；
   - 在 `_scan_terraform()` 扩展支持独立 `resource "aws_security_group_rule"` (`type = "ingress"`) 的 `0.0.0.0/0` / `::/0` 公网暴露检测（`OG-IAC-007`），并精确忽略 `egress` 出站规则。

### 验证结果
- 新增 `tests/test_v86_iac_checkov_k8s_caps_tf_sg_rule.py`（2 项回归测试），全量单测增至 **236 / 236 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #79 — 2026-11-30 14:33–14:40

### 对标产品与可取之处
- **Invariant Labs MCP-Scan / Snyk Agent Scan**（AI MCP 传输与配置安全审计）：扩展识别 `cline_mcp_settings.json` 与 `windsurf_mcp_config.json`，拦截远端非本机明文 `http://` MCP 传输 URL（`CWE-319`）、`headers` 块硬编码认证凭据（`CWE-798`）及 `python -c`/`node -e` 内联执行载荷。

### 核心修复与优化
1. **远端 MCP 传输安全、认证头与内联脚本检测增强（`openguard/scanners/ai_config_scanner.py`）**：
   - 在 `MCP_CONFIG_FILENAMES` 补充 `cline_mcp_settings.json` 与 `windsurf_mcp_config.json`；
   - 在 `_scan_mcp_config()` 新增远端非本机 `http://` MCP URL（放行 `localhost`/`127.0.0.1`/`[::1]`）与 `headers` 硬编码认证凭据检测，并在 `MCP_DANGEROUS_CMD_RE` 补充 `python -c` / `python3 -c` / `node -e`。

### 验证结果
- 新增 `tests/test_v87_ai_mcp_http_headers_and_inline.py`（1 项回归测试），全量单测增至 **237 / 237 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #80 — 2026-11-30 14:53–14:58

### 对标产品与可取之处
- **GoSec / SpotBugs / Semgrep**（Go 与 Java 多语言 SAST 规则）：在 Go 中识别 `exec.CommandContext(..., "bash", "-c", ...)`、`database/sql` `fmt.Sprintf` SQL 注入（GoSec G201）与 `template.HTML`/`JS`/`URL` XSS 绕过（GoSec G203）；在 Java 中识别 `ProcessBuilder("sh", "-c", ...)` 与 `ScriptEngine` / Spring `SpelExpressionParser.parseExpression` 动态表达式注入。

### 核心修复与优化
1. **Go 与 Java 多语言 SAST 规则扩展（`openguard/scanners/code_security_scanner.py`）**：
   - 在 `_scan_go_patterns()` 扩展 `OG-SAST-GO-002`（`exec.CommandContext`），新增 `OG-SAST-GO-004`（`fmt.Sprintf` SQLi）与 `OG-SAST-GO-005`（`template.HTML`/`JS`/`URL` XSS）；
   - 在 `_scan_java_patterns()` 扩展 `OG-SAST-JAVA-002`（`ProcessBuilder` Shell 调用），新增 `OG-SAST-JAVA-004`（`ScriptEngine` / SpEL 代码注入）。

### 验证结果
- 新增 `tests/test_v88_sast_go_java_gosec_spotbugs.py`（3 项回归测试），全量单测增至 **240 / 240 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #81 — 2026-11-30 15:13–15:17

### 对标产品与可取之处
- **Cppcheck / Flawfinder / Rust Clippy**（系统级语言内存安全与 TLS 校验审计）：在 C/C++ 中识别非常量格式化字符串漏洞（`printf`/`fprintf`/`syslog` `CWE-134`）；在 Rust 中识别 `danger_accept_invalid_certs`/`danger_accept_invalid_hostnames(true)` 禁用 TLS 校验（`CWE-295`），并将 `unsafe fn` 与标准 `/// # Safety` Rustdoc 纳入不变量审计。

### 核心修复与优化
1. **C/C++ 与 Rust SAST 规则扩展（`openguard/scanners/code_security_scanner.py`）**：
   - 在 `_scan_cpp_patterns()` 新增 `OG-SAST-CPP-003`（`CWE-134`，非常量格式化串注入）；
   - 在 `_scan_rust_patterns()` 新增 `OG-SAST-RS-004`（`CWE-295`，禁用 TLS 校验），并扩展 `OG-SAST-RS-003` 覆盖 `unsafe fn` 且识别 `/// # Safety` 文档豁免。

### 验证结果
- 新增 `tests/test_v89_sast_cpp_rust_cppcheck_clippy.py`（2 项回归测试），全量单测增至 **242 / 242 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #82 — 2026-11-30 15:33–15:38

### 对标产品与可取之处
- **SPDX Specification / FOSSA / Trivy**（高精度许可证标识符归一化与多工具清单识别）：避免 `"MIT"` / `"BSD"` 子串匹配误伤 `"Limited"` 等无关描述文本，覆盖 `Unlicense`、`CC0-1.0`、`0BSD`、`BSL-1.0`（Boost），并支持 Poetry `[tool.poetry].license` 与 `package.json` 字典型 `license.type` 项目许可证识别。

### 核心修复与优化
1. **许可证归一化误判修复与 Poetry 项目许可证识别（`openguard/scanners/license_analyzer.py`）**：
   - 将 `normalize_spdx_id()` 的 `"MIT"`/`"BSD"` 子串判断修复为词边界 `\bMIT\b`/`\bBSD\b`，并补充 `Unlicense`、`CC0-1.0`、`0BSD`、`BSL-1.0` 归一化；
   - 在 `LicenseAnalyzer.detect_project_license()` 补充 `[tool.poetry].license` 与 `package.json` `license.type` 提取。

### 验证结果
- 新增 `tests/test_v90_license_spdx_poetry_unlicense.py`（2 项回归测试），全量单测增至 **244 / 244 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #83 — 2026-11-30 15:53–15:57

### 对标产品与可取之处
- **OSV-Scanner / Trivy / Socket.dev**（实时漏洞公告精确映射与高频仿冒包拦截）：从 OSV API 响应精确解析真实严重度（`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`）、`affected[].ranges[].events[].fixed` 修复版本与 `aliases` CVE 别名（联动 CISA KEV 与 EPSS），而非统一硬编码为 `HIGH (7.0)`。

### 核心修复与优化
1. **OSV 漏洞元数据解析与仿冒包检测优化（`openguard/scanners/vuln_scanner.py`）**：
   - 新增 `_extract_osv_metadata()` 解析 OSV `database_specific.severity`、`fixed` 版本与 `aliases` CVE 别名（联动 CISA KEV / EPSS）；
   - 扩充 `POPULAR_PACKAGES_FOR_TYPOSQUAT` 覆盖 `boto3`、`botocore`、`transformers`、`langchain`、`colorama`、`cross-env`、`node-fetch`、`ua-parser-js`、`rimraf` 等高频投毒目标。

### 验证结果
- 新增 `tests/test_v91_vuln_osv_severity_fixed_typosquat.py`（2 项回归测试），全量单测增至 **246 / 246 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #84 — 依赖解析器 PEP 735 与 npm v1 嵌套锁文件支持（2026-11-30）

### 对标产品与可取之处
- **OSV-Scanner / Trivy / Syft**（现代依赖分组标准与历史嵌套锁文件递归解析）：支持 Python PEP 735 `[dependency-groups]`（区分 `{include-group = ...}` 引用与字符串依赖声明），并对 npm `lockfileVersion: 1` `package-lock.json` 递归展开嵌套 `dependencies` 与 `requires` 依赖图，避免遗漏深层传递依赖与版本冲突风险。

### 核心修复与优化
1. **依赖解析器多生态深度增强（`openguard/scanners/dependency_parser.py`）**：
   - 在 `_parse_pyproject_toml()` 中新增 PEP 735 `[dependency-groups]` 解析，提取全部字符串依赖项并跳过 `{include-group = ...}` 字典项；
   - 在 `_parse_package_lock()` 中以递归 `_walk_v1_deps()` 替换原先扁平循环，完整提取 npm v1 嵌套 `dependencies`（标记 `direct=False`）及 `requires` / 项目根边。

### 验证结果
- 新增 `tests/test_v92_dependency_pep735_and_v1_lock.py`（2 项回归测试），全量单测增至 **248 / 248 通过**（115.870s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #85 — 多平台开源治理与 CI/CD 成熟度评估增强（2026-11-30）

### 对标产品与可取之处
- **OpenSSF Scorecard**（`CI-Tests`、`Security-Policy`、`Packaging` 与跨平台仓库治理信号识别）：开源项目的 CI/CD、行为准则、Issue 模板与预提交防线不仅存在于 GitHub Actions 与 `.git/hooks/pre-commit`，也广泛分布于 CircleCI、Jenkins、Azure Pipelines、GitLab `.gitlab/issue_templates` 与 `.pre-commit-config.yaml` 等生态约定中；同时需兼容 Linux 大小写敏感文件系统下的 `readme.md` 及中文项目常见的 `README.zh-CN.md`。

### 核心修复与优化
1. **多平台开源治理检查增强（`openguard/scanners/governance_checker.py`）**：
   - `OG-GOV-001`：新增 `readme.md`、`README.zh-CN.md`、`README_zh.md` 主文档识别；
   - `OG-GOV-009`：补充 `.circleci/config.yml`、`Jenkinsfile` 与 `azure-pipelines.yml` CI 流水线识别；
   - `OG-GOV-011`：补充 `.gitlab/issue_templates` 与 `CODE_OF_CONDUCT.md` 社区治理识别；
   - `OG-GOV-012`：补充 `.pre-commit-config.yaml` 声明式预提交拦截防线识别。

### 验证结果
- 新增 `tests/test_v93_governance_scorecard_platforms.py`（2 项回归测试），全量单测增至 **250 / 250 通过**（110.514s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #86 — 自动密钥修复器（SecretRemediator）语法安全性与多字面量精度加固（2026-11-30）

### 对标产品与可取之处
- **Gitleaks / TruffleHog / Snyk**（安全自动修复与零破坏性重构）：自动脱敏替换硬编码凭据时，必须保持目标语言 AST 语法合法、运算符优先级安全，并在右侧含多个字符串字面量（如 `"Bearer " + "ghp_..."`）时精准定位真实密钥而非误替前缀字符串。

### 核心修复与优化
1. **自动密钥修复器加固（`openguard/remediation/secret_remediator.py`）**：
   - 修复 Python `f"..."` / `r"..."` / `u"..."` / `b"..."` 前缀字符串替换后残留前缀导致 `SyntaxError` 的隐患；
   - 基于 `finding.matched_masked` 前缀精确匹配右侧多字面量中的真实密钥（如 `"Bearer " + "ghp_..."` 不再误替 `"Bearer "`）；
   - 修复 `export const|let|var` 组合声明识别与连字符键名（如 `stripe-secret` -> `STRIPE_SECRET`）提取；
   - JS/TS 替换表达式外层加括号 `(process.env.VAR || "")` 避免 `+` 运算符优先级错误，扩展 `SUPPORTED_EXTS` 覆盖 `.mjs`/`.cjs`/`.mts`/`.cts`/`.toml`/`.ini`/`.cfg`，并跳过已使用 `os.environ` 的行。

### 验证结果
- 新增 `tests/test_v94_secret_remediator_syntax_and_mjs.py`（2 项回归测试），全量单测增至 **252 / 252 通过**（113.232s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #87 — 依赖自动升级器 PEP 508 上界约束、环境标记与 npm optionalDependencies/overrides 支持（2026-11-30）

### 对标产品与可取之处
- **OSV-Scanner Guided Remediation / Renovate / Dependabot**（精确版本区间更新与全字段覆盖）：自动升级受漏洞影响的依赖时，必须保留 PEP 508 逗号上界（如 `>=2.28.0,<3.0`）和分号环境标记（如 `; python_version >= '3.10'`），并覆盖 npm `optionalDependencies` 与 `overrides` 字段，避免破坏兼容性约束或遗漏可选/覆写依赖。

### 核心修复与优化
1. **依赖自动升级器增强（`openguard/remediation/dep_remediator.py`）**：
   - 修复 `_upgrade_requirements_txt()` 中 `old_ver` 正则吞掉 `,` 上界导致版本比较失真及上界丢失的问题；
   - 修复 `_upgrade_pyproject_toml()` 无法匹配带 `,` 上界或 `;` 环境标记的依赖项并完整保留后缀约束；
   - `_upgrade_package_json()` 补充 `optionalDependencies` 与 `overrides` 升级支持。

### 验证结果
- 新增 `tests/test_v95_dep_remediator_bounds_and_markers.py`（2 项回归测试），全量单测增至 **254 / 254 通过**（111.845s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #88 — SARIF 2.1.0 代码扫描元数据与跨提交去重指纹完善（2026-11-30）

### 对标产品与可取之处
- **Trivy / Semgrep / Zizmor**（GitHub Code Scanning 与 GitLab SAST 原生 SARIF 2.1.0 集成）：规范的 SARIF 2.1.0 导出需在规则侧提供 `security-severity` 分值（`9.5`/`7.5`/`5.0`/`2.5`）、`external/cwe/cwe-*` 标签、`precision` 精度与 `help` 修复建议，并在结果侧附带 `ruleIndex` 与 `partialFingerprints.primaryLocationLineHash` 以支持跨提交去重。

### 核心修复与优化
1. **SARIF 2.1.0 导出规范升级（`openguard/reporters/sarif_sbom_reporter.py`）**：
   - 新增 `_sarif_security_severity()` 与 `_sarif_fingerprint()`；
   - `add_rule()` 返回 `ruleIndex`，自动注入 `security-severity`、`external/cwe/cwe-*`、`precision: "high"` 与 `help` 修复建议；
   - 为全部四类结果（密钥/历史密钥、SAST/污点/IaC、依赖漏洞、许可证冲突）注入 `ruleIndex` 与 `partialFingerprints.primaryLocationLineHash`。

### 验证结果
- 新增 `tests/test_v96_sarif_security_severity_and_fingerprints.py`（1 项回归测试），全量单测增至 **255 / 255 通过**（112.376s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #89 — CycloneDX SBOM 差异报告与多评分严重度聚合完善（2026-11-30）

### 对标产品与可取之处
- **GitHub Dependency Review / Interlynk sbomqs**（PR 级 SBOM 变更审查与多源评分聚合）：当 CycloneDX 漏洞携带多条 `ratings`（如 CVSSv3 + CVSSv31）时，需取最高严重度而非首项；Markdown 差异报告除新增组件外，还应直观呈现版本升降级表与移除组件表。

### 核心修复与优化
1. **SBOM 差异比对与 Markdown 报告增强（`openguard/sbom_tools.py`）**：
   - 优化 `diff_cyclonedx_sboms()` 从多条 `ratings` 中选取最高严重度等级；
   - 在 `render_sbom_diff_markdown()` 中新增 `### Version Changes` 与 `### Removed Components` 明细表（各限 30 行）。

### 验证结果
- 新增 `tests/test_v97_sbom_diff_tables_and_ratings.py`（1 项回归测试），全量单测增至 **256 / 256 通过**（112.285s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #90 — AIBOM 模型权重格式与主流大模型供应商扩展（2026-11-30）

### 对标产品与可取之处
- **OWASP CycloneDX 1.6 ML-BOM / cdxgen / ModelScan**（AI 供应链资产全量盘点）：AI/ML 仓库除 `.pt`/`.safetensors`/`.h5` 外广泛使用 `.pth` 与 `.keras` 权重文件，且国内与开源大模型（ERNIE、Hunyuan、Yi、Gemma、Phi、Codestral、AWS Nova）调用也应纳入静态 AIBOM 识别与供应商归属映射。

### 核心修复与优化
1. **AIBOM 资产发现扩展（`openguard/aibom.py`）**：
   - `MODEL_WEIGHT_FORMATS` 新增 `.pth`（PyTorch/Pickle）与 `.keras`（Keras）权重格式；
   - `LLM_MODEL_ID_RE` 与 `_infer_provider()` 新增 `ernie-*`、`hunyuan-*`、`yi-*`、`gemma-*`、`phi-*`、`codestral-*` 与 `nova-*` 识别与厂商映射。

### 验证结果
- 新增 `tests/test_v98_aibom_models_and_formats.py`（1 项回归测试），全量单测增至 **257 / 257 通过**（113.214s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #91 — MCP AI 编程助手包安全预检注入防护与 Slopsquatting 扩展（2026-11-30）

### 对标产品与可取之处
- **Socket.dev / GuardDog / Snyk MCP**（AI Agent 安装前包安全防线）：AI 编程助手调用包安全校验工具时，除了常规 CVE 与仿冒包比对，还必须拦截含 Shell 元字符、空白或前导 `-` CLI 参数注入的恶意包名（避免直接返回 `SAFE`），并持续覆盖 `python3-*` 与主流大模型后缀型幻觉包（Slopsquatting）。

### 核心修复与优化
1. **MCP `check_package_safety` 防线加固（`openguard/mcp_server.py`）**：
   - 新增 `UNSAFE_PKG_SPEC_RE` 拦截含空白、Shell 元字符或前导 `-` 参数注入的包名及空包名，直接返回 `risk_level: "BLOCK"`；
   - 扩展 `SLOPSQUAT_SUSPICIOUS_RE` 覆盖 `python3-*` 及 `-chatgpt/gpt4/claude/llm-helper/sdk/client/utils` 命名模式。

### 验证结果
- 新增 `tests/test_v99_mcp_package_guardrail_injection.py`（2 项回归测试），全量单测增至 **259 / 259 通过**（112.278s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #92 — DX 仓库技术栈探测扩展与 OSError 容错加固（2026-11-30）

### 对标产品与可取之处
- **Biome / Ruff / Trivy / uv**（零配置技术栈自发现与跨平台容错）：项目初始化与诊断需兼容现代包管理器锁文件（Bun `bun.lock`/`bun.lockb`、PDM `pdm.lock`、Pipenv `Pipfile`、Gradle `build.gradle.kts`）及主流 AI 编程助手配置（`GEMINI.md`、`.windsurfrules`、`cline_mcp_settings.json`、`windsurf_mcp_config.json`），且在目录或钩子不可读时优雅降级不崩溃。

### 核心修复与优化
1. **DX 仓库探测增强与加固（`openguard/dx.py`）**：
   - `detect_repo_stack()` 扩展 `manifest_map` 支持 `Pipfile`、`Pipfile.lock`、`pdm.lock`、`bun.lock`、`bun.lockb`、`build.gradle`、`build.gradle.kts` 与 `compose.yaml`；
   - 扩展 AI 配置探测覆盖 `.windsurfrules`、`GEMINI.md`、`cline_mcp_settings.json` 与 `windsurf_mcp_config.json`；
   - 为 `.github/workflows` 遍历与 `.git/hooks/pre-commit` 读取补充 `OSError` 容错防护。

### 验证结果
- 新增 `tests/test_v100_dx_stack_manifests_and_oserror.py`（2 项回归测试），全量单测增至 **261 / 261 通过**（113.713s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #93 — 合规门禁未知可达性严重漏洞阻断与 VEX 统计完善（2026-11-30）

### 对标产品与可取之处
- **EU CRA / NIST SSDF / OWASP SCVS**（严格漏洞可利用性门禁与 VEX 闭环）：在跨语言项目中，未被调用图证明为 `unreachable` 的 `CRITICAL` 漏洞（如 `reachability_level="unknown"`）不应因未标记 `P0`/`KEV` 而绕过合规阻断；同时 VEX 研判汇总应显式统计 `in_triage_unknown` 保证四分桶总和一致。

### 核心修复与优化
1. **合规映射引擎加固（`openguard/compliance.py`）**：
   - 修复 `OG-CMP-02` 遗漏 `reachability_level != "unreachable"` 且 `severity == CRITICAL` 漏洞的问题；
   - 在 `vex_summary` 新增 `in_triage_unknown` 字段；
   - 在 `render_compliance_markdown()` 中对证据列 `|` 与换行进行转义，防止 Markdown 表格列错位。

### 验证结果
- 新增 `tests/test_v101_compliance_unknown_critical_and_vex.py`（1 项回归测试），全量单测增至 **262 / 262 通过**（112.837s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #94 — Monorepo 子目录增量扫描修复与 Web 本地目录/文件选择器（2026-11-30）

### 对标产品与可取之处
- **Semgrep / Gitleaks**（Monorepo 子目录精准增量扫描）：在子目录运行 `--diff` 或 `--staged` 时，`git diff` 必须附带 `--relative` 使输出路径与子目录相对路径对齐，避免全量漏报。
- **现代桌面/Web 安全工作台交互**：用户无需手动输入长路径，应支持一键可视化浏览本地目录/文件（并高亮识别 Git/PyPI/npm/Go/Cargo 项目仓）及调用系统原生文件选择对话框。

### 核心修复与优化
1. **Monorepo 子目录增量扫描修复（`openguard/baseline.py`）**：
   - `get_git_diff_added_lines()` 补充 `--relative` 参数并拦截含空白或控制字符的 `base_ref`。
2. **Web 本地目录/文件可视化选择器（`openguard/web/app.py` & `openguard/web/static/*`）**：
   - 新增 `GET /api/fs/list` 与 `POST /api/fs/dialog`（子进程 `tkinter.filedialog` 原生弹窗 + 无桌面降级）；
   - 前端输入栏新增 `选择目录/文件` 按钮与可视化弹窗，支持盘符/主目录快捷跳转、目录过滤与一键选定。

### 验证结果
- 新增 `tests/test_v102_baseline_monorepo_relative_diff.py`（2 项）与 `tests/test_v103_web_fs_picker.py`（2 项），全量单测增至 **266 / 266 通过**；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #95 — SLSA v1.0 / in-toto 构建证明结构校验与跨平台路径规范化（2026-11-30）

### 对标产品与可取之处
- **SLSA v1.0 / in-toto Statement v1 / Sigstore**（防伪造构建证明校验）：证明校验不仅要核对 `_type`、`predicateType` 与文件哈希，还必须强制校验 `predicate.buildDefinition.buildType`、`predicate.runDetails.builder.id` 以及全部 `subject`（含主审计对象）的 64 位十六进制 SHA-256 摘要，并保证跨平台（Windows/Linux）路径分隔符一致。

### 核心修复与优化
1. **SLSA 构建证明校验加固（`openguard/reporters/slsa_provenance.py`）**：
   - 在 `verify_slsa_provenance()` 中新增 `predicate.buildDefinition.buildType`、`predicate.runDetails.builder.id` 与全量 `subject[].digest.sha256`（64 位十六进制）校验；
   - 在 `render_slsa_provenance()` 中将 `subject[].name` 统一规范化为 POSIX 路径，并补充 `SECURITY.md` 与 `pom.xml` 摘要采集。

### 验证结果
- 新增 `tests/test_v104_slsa_provenance_validation.py`（2 项回归测试），全量单测增至 **268 / 268 通过**（108.996s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #96 — Dockerfile 多键环境变量凭据与 SetUID/SetGID 提权检测（2026-11-30）

### 对标产品与可取之处
- **Trivy / Checkov / Hadolint**（容器镜像层凭据防泄露与权限最小化）：Dockerfile 中常见单行多键值对 `ENV NODE_ENV=production API_KEY=...` 及裸 `API_KEY` / `SECRET` 命名，正则仅锚定行首单键会导致漏报；同时 `RUN chmod +s` / `4755` 设置 SetUID/SetGID 权限位会带来容器内提权风险（对标 Trivy `AVD-DS-0023`）。

### 核心修复与优化
1. **Dockerfile 安全扫描增强（`openguard/scanners/dockerfile_scanner.py`）**：
   - 重构 `OG-DOCKER-004` 支持单行多键值对 `ENV`/`ARG` 逐项扫描，并修复裸 `API_KEY` / `SECRET` / `TOKEN` / `PASSWORD` 键名匹配；
   - 新增 `OG-DOCKER-010` 检测 `RUN chmod +s` / `4755` SetUID/SetGID 容器提权隐患。

### 验证结果
- 新增 `tests/test_v105_dockerfile_multienv_and_setuid.py`（2 项回归测试），全量单测增至 **270 / 270 通过**（102.972s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #97 — GitHub Actions Zizmor 对标加固：安全 `env:` 降噪、数组表达式注入与不安全指令检测（2026-11-30）

### 对标产品与可取之处
- **Zizmor**（GitHub Actions 专用静态安全分析器，`template-injection` / `dangerous-triggers` / `unsecure-commands`）：将 `${{ github.event.* }}` 先绑定到 `env:` 环境变量再由 Shell 双引号引用是 GitHub 官方推荐的防注入修法，若正则扫描不区分 `env:` 块会误报安全代码；同时 `github.event.commits[0].message` 数组索引、`pull_request_target` 下的 `refs/pull/.../merge` 检出以及 `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`（CVE-2020-15228）均为高频真实漏洞模式。

### 核心修复与优化
1. **CI 工作流安全扫描精度与覆盖率提升（`openguard/scanners/ci_workflow_scanner.py`）**：
   - 在 `_scan_github_workflow()` 中增加 YAML `env:` 缩进块追踪，避免 `OG-CI-004` 误报安全 `env:` 环境变量绑定，同时修复 `SCRIPT_INJECTION_RE` 支持 `github.event.commits[0].message` / `author.name` / `author.email` 与 `head.repo.default_branch`；
   - 扩展 `OG-CI-003` 识别 `pull_request_target` 下的 `refs/pull/${{ github.event.pull_request.number }}/merge`、`head.repo.full_name` 与 `gh pr checkout`；
   - 新增 `OG-CI-010`（`HIGH`，`CWE-78`）检测 `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`。

### 验证结果
- 新增 `tests/test_v106_ci_zizmor_env_and_unsecure.py`（2 项回归测试），全量单测增至 **272 / 272 通过**（123.737s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。

---

## Round #98 — Docker Compose 默认公网端口暴露修复与 `seccomp:unconfined` 隔离检测（2026-11-30）

### 对标产品与可取之处
- **Checkov / Trivy Config**（云原生 IaC 与容器编排静态安全扫描，`CKV_DOCKER_10` / `AVD-DS-0001`）：在 Docker Compose 端口映射中，省略 `host_ip`（如 `"6379:6379"` 或仅填写 `published: 27017`）与 IPv6 通配 `[::]:5432:5432` 默认绑定全网 `0.0.0.0`/`::`，仅显式 `127.0.0.1` / `::1` 才限于本地回环；此外 `security_opt` 配置 `seccomp:unconfined` 或 `apparmor:unconfined` 会关闭内核系统调用沙箱。

### 核心修复与优化
1. **Docker Compose 安全审计加固（`openguard/scanners/iac_scanner.py`）**：
   - 修复 `OG-IAC-003` 对省略 `host_ip`、`/tcp` 后缀及 IPv6 `[::]` 通配端口映射漏报的问题，并保留 `127.0.0.1`/`::1` 本地回环安全放行；
   - 新增 `OG-IAC-010`（`HIGH`，`CWE-250`）检测 `security_opt` 中的 `seccomp:unconfined` 与 `apparmor:unconfined`。

### 验证结果
- 新增 `tests/test_v107_iac_compose_ports_and_seccomp.py`（2 项回归测试），全量单测增至 **274 / 274 通过**（117.136s）；
- `node --check openguard/web/static/app.js` 零语法错误；
- 自身审计：**100.0/100 (A+)**，合规映射 **COMPLIANT (8/8 · 100.0%)**，`openguard doctor .` `OK=6 | WARN=1 | ERROR=0`。
