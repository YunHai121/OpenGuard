# Changelog

All notable changes to **OpenGuard (开源卫士)** are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [Unreleased]

### Fixed & Hardened
- **对标 Checkov / Trivy 修复 Docker Compose 默认公网端口暴露漏报与 `seccomp:unconfined` 风险检测（Round #98）**：
  - `openguard/scanners/iac_scanner.py`：修复 `OG-IAC-003` 对省略 `host_ip`（如 `"6379:6379"`、`published: 27017`）与 IPv6 通配绑定（`"[::]:5432:5432/tcp"`）默认暴露至 `0.0.0.0` / `::` 导致漏报的缺陷；新增 `OG-IAC-010`（对标 Checkov `CKV_DOCKER_10` / Trivy `AVD-DS-0001`）检测 `security_opt` 中的 `seccomp:unconfined` / `apparmor:unconfined`。
  - 新增回归测试 `tests/test_v107_iac_compose_ports_and_seccomp.py`（2 个测试用例）。
- **对标 Zizmor 加固 GitHub Actions 表达式注入上下文识别、高危 PR 检出与不安全指令检测（Round #97）**：
  - `openguard/scanners/ci_workflow_scanner.py`：修复 `OG-CI-004` 在 `env:` 安全环境变量绑定块内误报 `${{ github.event.* }}` 及漏报 `github.event.commits[0].message` / `author.name` 数组索引表达式的缺陷；扩展 `OG-CI-003` 覆盖 `refs/pull/.../merge`、`head.repo.full_name` 与 `gh pr checkout` 危险检出；新增 `OG-CI-010`（对标 Zizmor `unsecure-commands` / CVE-2020-15228）拦截 `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`。
  - 新增回归测试 `tests/test_v106_ci_zizmor_env_and_unsecure.py`（2 个测试用例）。
- **对标 Trivy / Checkov / Hadolint 增强 Dockerfile 多键环境变量密钥与 SetUID 提权检测（Round #96）**：
  - `openguard/scanners/dockerfile_scanner.py`：修复 `OG-DOCKER-004` 在单行多键值对 `ENV`（如 `ENV NODE_ENV=production API_KEY=...`）时仅检查首键导致漏报硬编码凭据的缺陷；新增 `OG-DOCKER-010`（对标 Trivy `AVD-DS-0023`）检测 `RUN chmod +s` / `4755` SetUID/SetGID 容器提权隐患。
  - 新增回归测试 `tests/test_v105_dockerfile_multienv_and_setuid.py`（2 个测试用例）。
- **对标 SLSA v1.0 / in-toto Statement v1 / Sigstore 加固构建证明校验与跨平台路径规范化（Round #95）**：
  - `openguard/reporters/slsa_provenance.py`：修复 `verify_slsa_provenance()` 未校验 `predicate.buildDefinition.buildType`、`predicate.runDetails.builder.id` 与主审计对象 64 位 SHA-256 摘要格式导致空/伪造证明通过校验的缺陷；在 `render_slsa_provenance()` 中统一将 `subject[].name` 规范化为 POSIX 路径，并补充 `SECURITY.md` 与 `pom.xml` 摘要采集。
  - 新增回归测试 `tests/test_v104_slsa_provenance_validation.py`（2 个测试用例）。
- **Web 工作台新增本地目录/文件可视化选择器与系统原生选择弹窗（Round #94 增强）**：
  - `openguard/web/app.py`：新增 `GET /api/fs/list`（目录/文件浏览、盘符与主目录快捷跳转、`is_repo` 项目仓自动标识）与 `POST /api/fs/dialog`（子进程调用 `tkinter.filedialog` 拉起系统原生文件夹/文件选择弹窗，无桌面环境优雅降级）。
  - `openguard/web/static/index.html`、`styles.css`、`app.js`：在扫描输入栏内新增 `选择目录/文件` 按钮与可视化目录/文件选择弹窗（支持实时过滤、上级跳转、一键选定当前目录及系统原生弹窗），无需用户手输长路径。
  - 新增回归测试 `tests/test_v103_web_fs_picker.py`（2 个测试用例）。
- **对标 Semgrep / Gitleaks 修复 Monorepo 子目录增量扫描（`--diff` / `--staged`）路径错位漏洞（Round #94）**：
  - `openguard/baseline.py`：在 `get_git_diff_added_lines()` 的 `git diff` 命令中补充 `--relative` 参数，修复对 Monorepo 子目录执行 `--diff` / `--staged` 时 `git diff` 返回仓库根路径导致与子目录相对路径不匹配、从而静默漏报新增风险的缺陷；同时拦截含空白或控制字符的非法 `base_ref`。
  - 新增回归测试 `tests/test_v102_baseline_monorepo_relative_diff.py`（2 个测试用例）。
- **对标 EU CRA / NIST SSDF / OWASP SCVS 加固合规门禁对未知可达性严重漏洞的阻断与 VEX 统计（Round #93）**：
  - `openguard/compliance.py`：修复跨语言项目（如 Go/Rust/Java）中 `reachability_level="unknown"` 且非 `P0`/`KEV` 的 `CRITICAL` 级 CVE 意外绕过 `OG-CMP-02` 门禁的漏洞（仅 `unreachable` 可豁免）；在 `vex_summary` 中补充 `in_triage_unknown` 计数使 VEX 四分桶之和严格等于 `total_cves`；在 `render_compliance_markdown()` 中对证据列 `|` 与换行进行转义防止表格错位。
  - 新增回归测试 `tests/test_v101_compliance_unknown_critical_and_vex.py`（1 个测试用例）。
- **对标 Biome / Ruff / Trivy / uv 扩展 DX 仓库技术栈探测并加固文件系统异常防护（Round #92）**：
  - `openguard/dx.py`：在 `detect_repo_stack()` 中扩展 `manifest_map` 支持 `Pipfile`、`Pipfile.lock`、`pdm.lock`、`bun.lock`、`bun.lockb`、`build.gradle`、`build.gradle.kts` 与 `compose.yaml`；扩展 AI 配置探测覆盖 `.windsurfrules`、`GEMINI.md`、`cline_mcp_settings.json` 与 `windsurf_mcp_config.json`；为 `.github/workflows` 遍历与 `.git/hooks/pre-commit` 读取补充 `OSError` 容错防护。
  - 新增回归测试 `tests/test_v100_dx_stack_manifests_and_oserror.py`（2 个测试用例）。
- **对标 Socket.dev / GuardDog / Snyk MCP 加固 AI 编程助手包安全预检防线（Round #91）**：
  - `openguard/mcp_server.py`：在 `check_package_safety` 中新增 Shell 元字符/空格与前导 `-` CLI 参数注入拦截（如 `requests; curl ...`、`--extra-index-url=...`、空包名均直接返回 `BLOCK`）；扩展 `SLOPSQUAT_SUSPICIOUS_RE` 覆盖 `python3-*` 及 `-chatgpt/gpt4/claude/llm-helper/sdk` 等 AI 幻觉包命名模式。
  - 新增回归测试 `tests/test_v99_mcp_package_guardrail_injection.py`（2 个测试用例）。
- **对标 OWASP CycloneDX 1.6 ML-BOM / cdxgen / ModelScan 扩展 AIBOM 模型权重与大模型供应商识别（Round #90）**：
  - `openguard/aibom.py`：在 `MODEL_WEIGHT_FORMATS` 中补充 `.pth`（PyTorch/Pickle）与 `.keras`（Keras）权重格式识别；在 `LLM_MODEL_ID_RE` 与 `_infer_provider()` 中补充 `ernie-*`（Baidu ERNIE）、`hunyuan-*`（Tencent Hunyuan）、`yi-*`（01.AI）、`gemma-*`（Google）、`phi-*`（Microsoft）、`codestral-*`（Mistral AI）与 `nova-*`（AWS Bedrock）主流大模型标识与厂商归属映射。
  - 新增回归测试 `tests/test_v98_aibom_models_and_formats.py`（1 个测试用例）。
- **对标 GitHub Dependency Review / Interlynk sbomqs 完善 CycloneDX SBOM 差异报告与多评分严重度提取（Round #89）**：
  - `openguard/sbom_tools.py`：优化 `diff_cyclonedx_sboms()` 从多个 CycloneDX `ratings` 条目中提取最高严重度（避免仅取首项 `ratings[0]` 漏报高危评分）；在 `render_sbom_diff_markdown()` 中新增 `### Version Changes`（版本变更对比表）与 `### Removed Components`（移除组件表），补齐 PR 依赖审查可读性。
  - 新增回归测试 `tests/test_v97_sbom_diff_tables_and_ratings.py`（1 个测试用例）。
- **对标 Trivy / Semgrep / Zizmor 完善 SARIF 2.1.0 代码扫描元数据规范（Round #88）**：
  - `openguard/reporters/sarif_sbom_reporter.py`：在 `render_sarif()` 中新增 `_sarif_security_severity()`（映射 `CRITICAL: 9.5` / `HIGH: 7.5` / `MEDIUM: 5.0` / `LOW: 2.5`）、`external/cwe/cwe-*` 标准化标签、`precision: "high"`、`rule.help` 修复建议、`results[].ruleIndex` 索引关联以及基于规则与位置生成的 `_sarif_fingerprint()`（`partialFingerprints.primaryLocationLineHash`），全面适配 GitHub Code Scanning 与 GitLab SAST 去重与严重度排序。
  - 新增回归测试 `tests/test_v96_sarif_security_severity_and_fingerprints.py`（1 个测试用例）。
- **对标 OSV-Scanner Guided Remediation / Renovate / Dependabot 优化依赖自动升级器边界与区间解析（Round #87）**：
  - `openguard/remediation/dep_remediator.py`：修复 `_upgrade_requirements_txt()` 中 `requests>=2.28.0,<3.0` 等带逗号上界约束时 `old_ver` 误吞 `,<3.0` 导致版本比较失真及上界丢失的缺陷；修复 `_upgrade_pyproject_toml()` 无法匹配带 `,` 上界或 `;` 环境标记依赖字符串的缺陷并完整保留后缀约束；`_upgrade_package_json()` 补充 `optionalDependencies` 与 `overrides` 升级支持。
  - 新增回归测试 `tests/test_v95_dep_remediator_bounds_and_markers.py`（2 个测试用例）。
- **对标 Gitleaks / TruffleHog / Snyk 加固自动密钥修复器（SecretRemediator）语法安全性（Round #86）**：
  - `openguard/remediation/secret_remediator.py`：修复 Python `f"..."` / `r"..."` 前缀字面量替换后残留前缀导致 `SyntaxError` 的隐患；JS/TS 替换表达式外层增加括号 `(process.env.VAR || "")` 避免 `+` 拼接时的运算符优先级错误；`_make_env_var_name()` 支持连字符键名（如 `stripe-secret` -> `STRIPE_SECRET`）；扩展 `SUPPORTED_EXTS` 覆盖 `.mjs`/`.cjs`/`.mts`/`.cts`/`.toml`/`.ini`/`.cfg`，并跳过已使用 `os.environ` 的行。
  - 新增回归测试 `tests/test_v94_secret_remediator_syntax_and_mjs.py`（2 个测试用例）。
- **对标 OpenSSF Scorecard 拓展多平台开源治理与 CI/CD 成熟度评估（Round #85）**：
  - `openguard/scanners/governance_checker.py`：`OG-GOV-001` 新增 `readme.md` / `README.zh-CN.md` / `README_zh.md` 识别（兼容 Linux 大小写敏感文件系统与中文主文档）；`OG-GOV-009` 补充 `.circleci/config.yml`、`Jenkinsfile` 与 `azure-pipelines.yml` CI 识别；`OG-GOV-011` 补充 `.gitlab/issue_templates` 与 `CODE_OF_CONDUCT.md` 识别；`OG-GOV-012` 补充 `.pre-commit-config.yaml` 声明式防线识别。
  - 新增回归测试 `tests/test_v93_governance_scorecard_platforms.py`（2 个测试用例）。
- **对标 OSV-Scanner / Trivy / Syft 完善依赖解析器对 PEP 735 与 npm v1 嵌套锁文件的支持（Round #84）**：
  - `openguard/scanners/dependency_parser.py`：在 `_parse_pyproject_toml()` 中新增 PEP 735 `[dependency-groups]` 表解析（忽略 `{include-group = ...}` 字典项并提取全部字符串依赖声明）；在 `_parse_package_lock()` 中重构 npm `lockfileVersion: 1` 解析为递归 `_walk_v1_deps()`，完整提取嵌套 `dependencies`（标记 `direct=False`）及 `requires` 传递依赖边。
  - 新增回归测试 `tests/test_v92_dependency_pep735_and_v1_lock.py`（2 个测试用例）。
- **对标 OSV-Scanner / Trivy / Socket.dev 优化 OSV 漏洞元数据解析与仿冒包检测（Round #83）**：
  - 在 `VulnScanner._query_osv_batch()` 新增 `_extract_osv_metadata()`，精确解析 OSV 响应中的 `database_specific.severity`（映射 `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`）、`affected[].ranges[].events[].fixed` 修复版本及 `aliases` CVE 别名（联动 CISA KEV 与 EPSS 评分）；
  - 扩充 `POPULAR_PACKAGES_FOR_TYPOSQUAT` 高频投毒目标清单（新增 `boto3`、`botocore`、`transformers`、`langchain`、`colorama`、`cross-env`、`node-fetch`、`ua-parser-js`、`rimraf` 等）。
- **对标 SPDX 规范 / FOSSA / Trivy 修复许可证归一化误判与 Poetry 项目许可证识别（Round #82）**：
  - 修复 `license_analyzer.normalize_spdx_id()` 使用 `"MIT" in upper` 导致 `"Limited"` 等无关文本误判为 `MIT` 的缺陷（改为词边界 `\bMIT\b` / `\bBSD\b`），并补充 `Unlicense`、`CC0-1.0`、`0BSD`、`BSL-1.0` 归一化；
  - 增强 `LicenseAnalyzer.detect_project_license()` 支持 `[tool.poetry].license` 及 `package.json` 字典型 `license.type` 字段提取。
- **对标 Cppcheck / Flawfinder / Rust Clippy 增强 C/C++ 与 Rust SAST 规则（Round #81）**：
  - 在 `CodeSecurityScanner._scan_cpp_patterns()` 新增 `OG-SAST-CPP-003`（`CWE-134`，`printf`/`fprintf`/`syslog` 非常量格式化字符串注入）；
  - 在 `CodeSecurityScanner._scan_rust_patterns()` 新增 `OG-SAST-RS-004`（`CWE-295`，`danger_accept_invalid_certs`/`danger_accept_invalid_hostnames(true)` 禁用 TLS 校验），并扩展 `OG-SAST-RS-003` 支持 `unsafe fn` 与 `/// # Safety` 标准 Rustdoc 豁免识别。
- **对标 GoSec / SpotBugs / Semgrep 增强 Go 与 Java 多语言 SAST 规则（Round #80）**：
  - 在 `CodeSecurityScanner._scan_go_patterns()` 新增 `OG-SAST-GO-004`（`database/sql` `fmt.Sprintf` SQL 注入，对标 GoSec G201）、`OG-SAST-GO-005`（`template.HTML`/`JS`/`URL` XSS 绕过，对标 GoSec G203），并扩展 `OG-SAST-GO-002` 覆盖 `exec.CommandContext(..., "bash", "-c", ...)`；
  - 在 `CodeSecurityScanner._scan_java_patterns()` 扩展 `OG-SAST-JAVA-002` 覆盖 `ProcessBuilder("sh", "-c", ...)`，并新增 `OG-SAST-JAVA-004`（`ScriptEngine` / Spring `SpelExpressionParser.parseExpression` 代码注入）。
- **对标 MCP-Scan / Snyk 增强远端 MCP 传输安全、认证头与内联脚本检测（Round #79）**：
  - 在 `AIConfigSecurityScanner` 扩展识别 `cline_mcp_settings.json` 与 `windsurf_mcp_config.json`，新增远端非本机明文 `http://` MCP URL（`CWE-319`）与 `headers` 硬编码认证凭据检测（`CWE-798`）；
  - 在 `MCP_DANGEROUS_CMD_RE` 补充检出 `python -c` / `python3 -c` / `node -e` 内联执行载荷。
- **对标 Checkov / Trivy-Config 增强 Kubernetes 内核权限与 Terraform 独立安全组规则审计（Round #78）**：
  - 在 `IaCScanner._scan_kubernetes_yaml()` 补充审计 `ephemeralContainers` 及容器 `securityContext.capabilities.add` 高危内核权限（`ALL`/`SYS_ADMIN`/`NET_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`，`OG-IAC-004`）；
  - 在 `IaCScanner._scan_terraform()` 扩展支持独立 `resource "aws_security_group_rule"` (`type = "ingress"`) 的 `0.0.0.0/0` / `::/0` 公网暴露检测（`OG-IAC-007`），并忽略 `egress` 出站规则。
- **对标 Zizmor / OpenSSF Scorecard 增强 GitHub Actions 自托管 Runner 与表达式/密钥泄露检测（Round #77）**：
  - 在 `CIWorkflowScanner` 新增 `OG-CI-009`（检出 `runs-on: self-hosted` 持久化执行器暴露风险，对标 Zizmor `self-hosted-runner`）；
  - 扩展 `OG-CI-004` 表达式注入覆盖 `review_comment.body`、`release.name/body/tag_name`、`pull_request.head.repo.full_name` 与 `workflow_run.head_repository.full_name`，并扩展 `OG-CI-008` 覆盖 `echo ${{ secrets.* }}` 与 `env | curl/wget/xxd` 凭据外传。
- **对标 Gitleaks / TruffleHog 新增包仓库与监控/API 平台高信号凭据规则（Round #76）**：
  - 在 `secret_rules.py` 新增 `OG-SEC-054`（PyPI API Token `pypi-AgE...`）、`OG-SEC-055`（Grafana Service Account Token `glsa_...`）与 `OG-SEC-056`（Postman API Key `PMAK-...`），内置密钥规则库扩充至 60 条。
- **对标 Socket.dev / Datadog GuardDog 扩展 `yarn.lock`、`pnpm-lock.yaml` 锁文件投毒与 `setup.py` 原语检测（Round #75）**：
  - 在 `InstallScriptScanner` 新增 `_scan_text_lockfile_integrity()`，检出 `yarn.lock` 与 `pnpm-lock.yaml` 中的明文 `http://` / `git://` / `git+http://` 下载源（`OG-SUP-LOCK-001`）及弱 `sha1-` 完整性摘要（`OG-SUP-LOCK-002`）；
  - 在 `_scan_setup_py()` 扩充 `subprocess.check_call`、`subprocess.check_output`、`ctypes.CDLL`、`__import__` 与 `compile` 高危安装期调用识别。
- **对标 Semgrep JS / GitHub CodeQL 增强 JS/TS 跨语句污点分析与 React/Next.js 覆盖（Round #74）**：
  - 在 `JSTaintAnalyzer` 新增 Next.js App Router（`req.nextUrl.searchParams.get`、箭头函数作用域边界）与 Koa（`ctx.query`/`ctx.request.body`）污点源支持；
  - 扩展 `OG-TAINT-JS-001` 覆盖 `spawn`/`spawnSync`/`execFile(..., { shell: true })`、`OG-TAINT-JS-002` 覆盖 `dangerouslySetInnerHTML`/`outerHTML`/`insertAdjacentHTML`、`OG-TAINT-JS-004` 覆盖 `fs.promises.*` 与 `res.sendFile`/`res.download`，并新增 `OG-TAINT-JS-006`（`CWE-94`，`eval`/`new Function`/`vm.runIn*Context` 动态代码执行）。
- **对标 Semgrep Taint / GitHub CodeQL 增强 Python AST 污点传播与代码注入/SSTI 检测（Round #73）**：
  - 在 `PythonTaintAnalyzer` 新增元组/列表解包赋值逐元素污点传播（`_assign_target_taint`），补充 `flask.request.*` / `request.path_params` / `request.body` / `request.query` 污点源；
  - 扩展 `OG-TAINT-PY-001` 支持 `execute(sql=...)` 关键字参数 SQLi、`OG-TAINT-PY-002` 支持 `asyncio.create_subprocess_shell()`，并新增 `OG-TAINT-PY-005`（`CWE-94`，`jinja2.Template`/`eval`/`exec` SSTI/代码注入数据流追踪）。
- **对标 Hadolint / Trivy 增强 Dockerfile 容器权限与端口暴露审计规则（Round #72）**：
  - 在 `DockerfileScanner` 新增 `OG-DOCKER-007`（`RUN sudo` 最小权限违规，对标 Hadolint DL3004 / Trivy AVD-DS-0010）、`OG-DOCKER-008`（`chmod 777`/`a+rwx`/`o+w` 过度权限，对标 Trivy AVD-DS-0012 / Checkov）与 `OG-DOCKER-009`（`EXPOSE 22/23/3389` 高危管理端口暴露，对标 Hadolint DL3011 / Trivy AVD-DS-0006）。
- **对标 Protect AI ModelScan / Trail of Bits Fickling 增强 ML 模型 `.npy`/`.npz` 扫描与反绕过检测（Round #71）**：
  - 在 `MLModelScanner` 新增纯标准库 NumPy `.npy`（v1/v2/v3 `|O` 对象数组）与 `.npz` 归档静态反序列化检测，扩展识别 `shutil`、`code`、`pdb`、`asyncio.subprocess`、`torch.load`、`torch.storage._load_from_bytes`、`joblib.load`、`keras.models.load_model` 等 ModelScan/Fickling 高危原语；
  - 修复 `_looks_like_pickle_stream()` 对协议 0 末尾追加超过 16 字节填充导致 `.` 判定失效的绕过缺陷，并补充协议 1 (`0x80 0x01`) 与 `i`（`INST`）起始识别。
- **对标 Socket.dev / Trivy / OSV-Scanner 增强 CVE 可达性分析覆盖与越界容错（Round #70）**：
  - 在 `ReachabilityAnalyzer` 补充 `.mts` / `.cts` 现代 TypeScript 扩展名及 `export ... from '...'` 重导出解析，扩充 `python-dateutil`、`pyopenssl`、`python-magic`、`protobuf`、`attrs` 的 PyPI 导入别名映射；
  - 为 `collect_imports_and_calls()` 补充符号链接越界 `relative_to()` `ValueError` 防护。
- **对标 Interlynk sbomqs / Trivy 优化 CycloneDX SBOM 质量评分与漂移对比（Round #69）**：
  - 修复 `sbom_tools._is_copyleft()` 将 `MIT OR GPL-3.0-only` 双许可误判为强传染性 Copyleft 漂移的缺陷，并支持聚合组件多条 `licenses` 声明；
  - 增强 `score_sbom_quality()` `NTIA-2` 校验（识别 CycloneDX 1.5 `tools.components/services` 空对象与 `authors`），并对 `render_sbom_diff_markdown()` 漏洞描述中的换行与 `|` 进行安全转义。
- **对标 OpenSSF Scorecard 对齐工程治理体检与多语言测试识别（Round #68）**：
  - 在 `GovernanceChecker.check_repository()` 扩展识别 `.gitlab/SECURITY.md`、`docs/SECURITY.md`、`.gitlab/CONTRIBUTING.md`、`docs/CONTRIBUTING.md`；
  - 扩展 `OG-GOV-008` 识别 Go（`*_test.go`）与 TS/React（`*.test.ts`/`*.spec.js`/`*.test.tsx`/`*.spec.tsx`）测试文件，并修复空 `.github/workflows/` 目录误判为已配置 CI（`OG-GOV-009`）的缺陷。
- **对标 Socket.dev / Snyk 增强 `package-lock.json` v1 锁文件与明文 Git 源投毒检测（Round #67）**：
  - 修复 `InstallScriptScanner._scan_package_lock_integrity()` 仅扫描 v2/v3 `"packages"` 导致遗漏 npm v1 `"dependencies"` 锁文件投毒的缺陷；
  - 新增 `git://` 与 `git+http://` 明文 Git 传输依赖源告警（`OG-SUP-LOCK-001`）。
- **对标 Semgrep / Bandit / GuardDog 扩展 Python 不安全反序列化 SAST 规则（Round #66）**：
  - 在 `CodeSecurityScanner._scan_python_ast()` 扩展 `OG-SAST-PY-002` 覆盖 `dill.loads/load`、`cloudpickle.loads/load`、`jsonpickle.decode` 与 `joblib.load`，并扩展 `OG-SAST-PY-003` 覆盖 `yaml.unsafe_load()`。
- **对标 Gitleaks / TruffleHog 新增 CI/密钥管理平台高信号凭据规则（Round #65）**：
  - 在 `secret_rules.py` 新增 `OG-SEC-051`（GitLab Runner Token `glrt-`）、`OG-SEC-052`（Doppler Token `dp.st./dp.pt./dp.ct.`）与 `OG-SEC-053`（HashiCorp Vault Token `hvs./hvb.`），内置规则库扩充至 57 条。
- **对标 Zizmor / OpenSSF Scorecard 增强 GitHub Actions 表达式注入与 Docker Action 锁定检测（Round #64）**：
  - 扩展 `ci_workflow_scanner.SCRIPT_INJECTION_RE` 覆盖 `pull_request.head.ref/label`、`workflow_run.head_branch/head_commit.message` 及 `workflow_dispatch` `inputs.*` 表达式注入（`OG-CI-004`）；
  - 新增 `uses: docker://...:latest` 与未指定标签容器 Action 的可变镜像告警（`OG-CI-006`）。
- **对标 Checkov / Trivy-Config 增强 Docker Compose 与 Kubernetes 云原生 IaC 审计（Round #63）**：
  - 在 `IaCScanner._scan_docker_compose()` 新增 `pid: host` / `ipc: host` 宿主机命名空间共享检测（`OG-IAC-003`）及 `cap_add` 高危内核权限（`ALL`/`SYS_ADMIN`/`NET_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`）检测（`OG-IAC-001`）；
  - 在 `IaCScanner._scan_kubernetes_yaml()` 新增敏感 `hostPath` 挂载（`/var/run/docker.sock`、`/`、`/etc`、`/root`、`/var/run`）检测（`OG-IAC-002`）。
- **恶意安装脚本管道绕过检测、现代 TS SAST 扩展名及越界路径容错（Round #62）**：
  - 增强 `install_script_scanner.OG-SUP-NPM-001` 正则覆盖，补充检出 npm 生命周期脚本中 `| sudo bash`、`| /usr/bin/python3`、`dash`/`ash` 等管道执行绕过；
  - 在 `CodeSecurityScanner.scan_directory()` 补充 `.mts` / `.cts` 现代 TypeScript 扩展名 SAST 扫描支持，并为 `InstallScriptScanner` 与 `CodeSecurityScanner` 补充符号链接越界 `relative_to()` `ValueError` 防护。
- **AI/MCP 配置与 ML 模型扫描器命令绕过检测及越界路径容错（Round #61）**：
  - 增强 `ai_config_scanner.MCP_DANGEROUS_CMD_RE` 正则覆盖，补充检出 `.mcp.json` 中 `| sudo bash`、`| /usr/bin/python3`、`dash/ash -c` 等投毒命令；
  - 为 `AIConfigSecurityScanner` 与 `MLModelScanner` 的 `os.walk()` 及 `scan_file()` 补充 `relative_to()` 越界 `ValueError` 防护。
- **Python 3.10 安装依赖对齐与依赖解析越界路径容错（Round #60）**：
  - 在 `requirements.txt` 同步补充 `tomli>=2.0.1; python_version < '3.11'`，确保 Python 3.10 用户使用 `pip install -r requirements.txt && pip install -e . --no-build-isolation --no-deps` 时可直接解析 `pyproject.toml`；
  - 为 `DependencyParser.parse_repository()` 的 `os.walk()` 补充 `relative_to()` 越界 `ValueError` 防护，防止外部符号链接导致依赖/SBOM 解析崩溃。
- **Dockerfile / IaC 扫描器管道执行检测增强与越界路径容错（Round #59）**：
  - 增强 `dockerfile_scanner.PIPE_SHELL_RE` 正则覆盖，补充检出 `| sudo bash`、`| /bin/sh`、`| env ash`、`| python3` 等管道执行绕过；
  - 为 `DockerfileScanner` 与 `IaCScanner` 的 `os.walk()` 及 `scan_file()` 补充 `relative_to()` 越界 `ValueError` 防护，防止符号链接指向仓库外路径时扫描崩溃。
- **CI/CD 流水线管道执行检测增强与越界路径容错（Round #58）**：
  - 增强 `ci_workflow_scanner.PIPE_TO_SHELL_RE` 正则覆盖，补充检出 GitHub Actions / GitLab CI 中 `| sudo bash`、`| env ash`、`| /bin/sh` 等特权/绝对路径/Alpine Shell 管道执行绕过；
  - 为 `.github/workflows` 遍历增加 `OSError` 容错，并为 `os.walk()` 符号链接越界 `relative_to()` 增加 `ValueError` 防护。
- **DX 仓库探测与 GitLab CI / 权限异常容错加固（Round #57）**：
  - 在 `dx.detect_repo_stack()` 中补充 `.gitlab-ci.yml` -> `"GitLab CI"` 生态识别与 `.pre-commit-config.yml` 识别，并为目录遍历增加 `OSError`/`PermissionError` 容错；
  - 在 `dx.run_doctor()` 中补充 `.gitlab/CODEOWNERS` 与 `docs/CODEOWNERS` 治理文件识别。
- **MCP Server JSON-RPC 2.0 协议健壮性与边界校验加固（Round #56）**：
  - 修复 `mcp_server.handle_jsonrpc_request()` 收到非对象 JSON（如 `[]`、`null`）时触发 `AttributeError` 崩溃的缺陷，返回标准 `-32600 Invalid Request`；
  - 完善无 `id` 通知（如 `initialized`）静默放行及 `tools/call` 非对象 `arguments` 参数返回 `-32602 Invalid params`。
- **PDF 报告 XML 控制字符清洗与跨平台 TTC 字体索引修复（Round #55）**：
  - 在 `pdf_reporter.render_pdf_bytes()` 中过滤 `\x00`、ANSI `\x1b` 等 XML 1.0 非法控制字符，防止 ReportLab `Paragraph` 解析崩溃；
  - 在 `_ensure_cjk_font()` 加载 `.ttc` 字体集时显式传入 `subfontIndex=0`，提升 Linux/macOS/Windows 跨平台渲染稳定性。
- **Git 历史扫描 `diff.noprefix` 兼容、无 Git 容错与 LOC 现代扩展名补充（Round #54）**：
  - 修复 `GitHistoryScanner.scan_history()` 在 `diff.noprefix=true` 下 `+++ b/` 前缀缺失导致历史幽灵密钥静默漏报的缺陷，并为 `get_git_metadata()` 增加缺失 `git` 可执行文件时的异常兜底；
  - 在 `loc_counter.LANGUAGE_MAP` 补充 `.mjs`、`.cjs`、`.mts`、`.cts`、`.cc`、`.hpp` 扩展名统计支持。
- **Python AST `os.environ.get()` 环境变量读取识别失效修复（Round #53）**：
  - 修复 `ast_analyzer.analyze_python_source()` 仅展开单层 `ast.Attribute` 导致 `os.environ.get(...)` 被截断为 `"get"`、无法触发 `is_env_lookup` 误报降噪的缺陷，同时去重多行赋值的 `assign:` 标签。
- **HTML 报告内联 JSON XSS 防护与 SVG 徽章 XML 转义加固（Round #52）**：
  - 在 `html_reporter.render_html_report()` 中对内联 `OG_META` JSON 转义 `</` 为 `<\/` 防止 `</script>` 注入截断，并为缺失 `fixed_version` 的漏洞显示“待上游发布”；
  - 在 `badge_generator.render_badge_svg()` 中对 `grade` 执行 XML 属性/文本转义，确保任意等级字符下 SVG 合法。
- **Markdown 报告/PR 表格防破坏转义与缓存指纹完善（Round #51）**：
  - 为 `markdown_reporter.render_markdown_report()` 与 `render_pr_comment()` 新增 `_md_cell()` 转义单元格中的 `|` 与换行符，防止漏洞摘要或 `curl | bash` 规则名破坏 GitHub/GitLab Markdown 表格渲染；
  - 在 `scan_cache.compute_config_fingerprint()` 中纳入 `max_file_size_kb`，确保文件体积阈值调整后缓存自动失效。
- **Web 误报忽略接口点文件截断与多语言注释语法修复（Round #50）**：
  - 修复 `web/app.py` `/api/triage/ignore` (`mode="ignorefile"`) 使用 `.lstrip("./")` 误剥离 `.env`、`.github/workflows/...` 等隐藏文件前导 `.` 的缺陷，改为 `fpath.relative_to(root).as_posix()`；
  - 扩展 `mode="inline"` 注释语法支持 `.mjs`/`.cjs`/`.mts`/`.cts`、C/C++、C#、Kotlin、Swift、Scala、PHP (`//`) 及 HTML/XML/Markdown (`<!-- -->`)。
- **密钥自动修复 `import os` 语法破坏与路径穿越防护（Round #49）**：
  - 修复 `SecretRemediator.remediate()` 在含多行模块 Docstring 或 `from __future__ import annotations` 的 Python 文件中错误插入 `import os` 导致 `SyntaxError` 的缺陷，改为基于 AST 精确定位于 Docstring 与 `__future__` 导入之后；
  - 为 `SecretRemediator.remediate()` 增加 `resolve().is_relative_to(root)` 路径穿越校验。
- **忽略规则路径前缀误匹配修复与 `--diff` 跨平台路径对齐（Round #48）**：
  - 修复 `config.is_path_excluded()` 对 `src/v1` 等无通配符路径执行字符串前缀匹配导致 `src/v10/handler.py` 等同前缀兄弟目录被静默跳过扫描的漏报缺陷；
  - 统一 `OpenGuardAuditor` `--diff` / `--staged` 增量过滤路径的 POSIX `/` 归一化。
- **漏洞扫描器版本上界误判与 Monorepo 多版本 CVE 漏报修复（Round #47）**：
  - 修复 `vuln_scanner._safe_parse_version()` 将 `<3.0.0` / `!=2.31.0` 等无下界约束误解析为已安装版本并清理 `_query_osv_batch()` 复合版本字符串；
  - 修复 `VulnScanner.scan_components()` 按 `(id, pkg_lower)` 去重导致 Monorepo 多版本受影响组件被静默折叠的问题，并对齐 PyPI PEP-503 包名归一化。
- **SPDX 复合许可证 `AND` / `OR` 表达式合规评估修复（Round #46）**：
  - 修复 `LicenseAnalyzer._check_pair()` 未处理 `MIT AND GPL-3.0` / `Apache-2.0 AND AGPL-3.0` 等合取（`AND`）复合许可证导致强传染性义务被静默放行的合规绕过缺陷，并修复带括号复合表达式（如 `(MIT OR GPL-3.0)`、`MIT OR (Apache-2.0 AND GPL-3.0)`）与 `LGPL-3.0 OR GPL-3.0` 的最小/最大严格度判定。
- **SARIF 2.1.0 URI 跨平台标准化与 CycloneDX `bom-ref`/`purl` 精确映射修复（Round #45）**：
  - 修复 `sarif_sbom_reporter.render_sarif()` 未将 Windows 反斜杠转换为 POSIX `/` 及 `import_locations.split(":")[0]` 误截断 Windows 盘符路径（`C:\...` -> `C`）的问题；
  - 修复 `render_cyclonedx()` 在多版本同名组件并存时仅绑定首个 `bom-ref` 导致 CVE `affects.ref` 错配的问题，并避免输出空字符串 `purl`。
- **Baseline 跨平台路径归一化、`diff.noprefix` 兼容与 PyPI PEP-503 依赖安全升级（Round #44）**：
  - 修复 `baseline.fingerprint_secret()` 与 `fingerprint_sast()` 未统一 Windows/POSIX 路径分隔符导致跨平台基线指纹失配的问题，并在 `get_git_diff_added_lines()` 中显式强制 `-c diff.noprefix=false` 与拦截 `-` 开头参数注入；
  - 修复 `DependencyRemediator` 对 PyPI PEP-503 等价包名（如 `scikit_learn` vs `scikit-learn`）匹配漏修的问题，并在 `requirements.txt` 与 `pyproject.toml` 升级路径中增加防降级保护。
- **SBOM 多组件影响 Diff 漏检与 SLSA 摘要剥离校验修复（Round #43）**：
  - 修复 `sbom_tools.diff_cyclonedx_sboms()` 仅索引漏洞 `affects[0]` 导致多组件受影响 CVE 漏报的问题，并升级 `score_sbom_quality()` 的 `specVersion` 为数值元组比较（兼容 `1.10+`）；
  - 修复 `slsa_provenance.verify_slsa_provenance()` 对缺少 `digest.sha256` 的文件 subject 静默放行的校验绕过缺陷。
- **自定义策略 `/**/` Glob 匹配与治理检查遍历剪枝修复（Round #42）**：
  - 修复 `PolicyEngine.scan_custom_code_rules()` 中 `src/**/*.py` 类 `/**/` Glob 无法匹配直接子文件 `src/app.py` 的边界问题；
  - 将 `GovernanceChecker` `OG-GOV-008` 的全盘 `rglob("*")` 替换为提前剪枝 `DEFAULT_EXCLUDE_DIRS` 的 `os.walk()`，避免扫描大型 `node_modules`/`.venv` 目录。
- **JS/TS 多行 ES Module `import` 可达性分析漏报修复（Round #41）**：
  - 修复 `ReachabilityAnalyzer._extract_js_imports_and_calls()` 逐行匹配导致多行 `import {\n ...\n} from 'pkg'` 漏检并误将高危 CVE（如 `CVE-2025-55182`）降级为 `unreachable` 的漏报缺陷；同步支持 `import type`、`import * as` 与动态 `import()` 语法。
- **密钥扫描默认目录剪枝与 npm 联动窃密钩子覆盖扩展（Round #40）**：
  - 修复 `SecretScanner.scan_directory()` 在传入空 `exclude_patterns` 时未跳过 `DEFAULT_EXCLUDE_DIRS`（如 `.git`、`node_modules`）的问题；
  - 扩展 `InstallScriptScanner` 识别 `package.json` 生命周期钩子直接调用的 `./scripts/*.sh`/`.py` 脚本及 Python `requests.*`/`httpx.*` 凭据外传 Sink（`OG-SUP-NPM-005`）。

### Improved
- **GitLab CI `image.name` 对象语法与 Dockerfile 多行续行指令检测（Round #39）**：
  - 扩展 `CIWorkflowScanner._scan_gitlab_ci()` 支持 GitLab CI `image:\n  name: <ref>` 对象语法的 `:latest`/未锁标签检测（`OG-CI-006`）；
  - 扩展 `DockerfileScanner` 拼接反斜杠（`\`）多行续行指令以检出跨行 `RUN curl ... \\\n | bash`（`OG-DOCKER-003`），并识别 `USER 0:app` / `USER root:app` 混合 UID 特权用户（`OG-DOCKER-002`）。
- **ML 模型 Pickle 绕过 Gadget 扩容与 AIBOM HuggingFace 关键字参数发现（Round #38）**：
  - 扩展 `MLModelScanner` 危险指令表覆盖 `builtins.open`、`pickle.loads`/`_pickle.loads`、`dill.loads`、`cloudpickle.loads` 与 `torch.hub.load` 等反序列化绕过原语；
  - 增强 `aibom.discover_ai_assets()` 支持 `from_pretrained(pretrained_model_name_or_path=...)` 与 `load_dataset(path=...)` 关键字传参提取，并将 `load_dataset(..., revision="main")` 准确标记为未锁定版本（`pinned=False`）。

### Fixed & Hardened
- **K8s 空模板崩溃修复、Compose 长语法端口暴露与 SAST 默认目录剪枝（Round #37）**：
  - 修复 `IaCScanner._scan_kubernetes_yaml()` 遇到 `template: null` 或 `jobTemplate: null` 时因 `NoneType.get()` 抛出 `AttributeError` 崩溃的缺陷；
  - 扩展 `IaCScanner._scan_docker_compose()` 支持长语法字典格式端口（`host_ip: "0.0.0.0"` + `published: 5432`）公网暴露检测；
  - 修复 `CodeSecurityScanner.scan_directory()` 在自定义空 `exclude_patterns` 时未跳过 `DEFAULT_EXCLUDE_DIRS`（如 `node_modules`、`.git`）的问题。
- **依赖解析目录剪枝、复合版本约束截断与 npm 字典型许可证兼容修复（Round #36）**：
  - 修复 `DependencyParser.parse_repository()` 遍历目录时未按 `exclude_patterns` 提前剪枝子目录的性能与排除缺陷；
  - 修复 `_parse_pyproject_toml()` 解析 `[tool.poetry.dependencies]` 复合版本约束（如 `">=0.27.0, <1.0"`）时保留 `,` 后半段导致 PURL 与 CVE 版本比对失真的问题；
  - 兼容 `package-lock.json` 中 `{"type": "MIT"}` 字典格式的 `license` 字段提取。
- **JS/Python 跨语句污点作用域隔离与关键字参数漏报修复（Round #35）**：
  - 修复 `JSTaintAnalyzer` 中 `path_guarded` / `proto_guarded` 状态跨路由/函数泄漏及 `url.startsWith("https://")` 误抑制后续 `CWE-22` 目录穿越检测的漏报缺陷（改为在路由/函数边界重置状态，并要求路径边界前缀校验）；
  - 修复 `PythonTaintAnalyzer` 对 `subprocess.run(args=..., shell=True)` 与 `open(file=...)` 等关键字参数传参漏报的问题。
- **AI 规则与 MCP 配置跨平台/精确行号检测修复（Round #34）**：
  - 修复 `AIConfigSecurityScanner._scan_mcp_config()` 仅精确匹配 `"npx"`/`"uvx"`/`"bunx"` 导致 Windows 扩展名（`npx.cmd`、`bunx.exe`）或绝对路径（`/usr/local/bin/uvx`）未锁定版本启动器被漏报的问题；
  - 修复多服务 `.mcp.json` 中 `env` 硬编码凭据行号定位始终从第 1 行检索的问题（改为从当前服务起始行 `start_line=ln` 检索）；
  - 扩展 `is_ai_rule_file()` 覆盖 `.windsurf/rules/` 与 `.clinerules/` 规则目录。

### Improved
- **Markdown 审计报告合规证据列补齐与 260 样本基准复测（Round #33）**：在 `render_markdown_report()` 第 9 节合规映射摘要表补充`审计证据`列，并复测 260 样本基准保持 `Precision 1.0000 / Recall 1.0000 / F1 1.0000 / FPR 0.0000`。

## [1.5.0] - 2026-11-27

### Fixed & Hardened
- **`--staged` 暂存区增量审计生效修复与 HTML 报告分类标签完善（Round #31）**：
  - 修复 `OpenGuardAuditor._audit_local_path()` 未消费 `cfg.staged_only` 导致 `openguard scan . --staged`（含 `pre-commit` 钩子）全量扫描工作区而非仅拦截暂存区变更的核心缺陷；
  - 为 `SecretScanner.scan_diff_lines()` 的 `git show` 补充 15 秒超时保护，并在 `html_reporter.py` 补全 `OG-ML-`（`ML 模型安全`）与 `OG-HYG-`（`敏感产物卫生`）分类徽章。
- **Git 历史幽灵密钥中文路径解析与超时保护、`.gitignore` 模板完善（Round #30）**：
  - 修复 `GitHistoryScanner.scan_history()` 缺少 `-c core.quotepath=false` 导致中文历史文件名被转义及 `+++ /dev/null` 未重置 `current_file` 的问题，并补充 60 秒子进程超时与异常兜底；
  - 完善 `DocGenerator.GITIGNORE_TEMPLATE` 覆盖 `.pypirc`、`.netrc`、`*.jks`、`*.keystore`、`*.ppk`、`*.ovpn`。
- **增量缓存中文路径编码崩溃修复与 `.mjs`/`.cjs` SAST 扩展（Round #29）**：
  - 修复 `scan_cache.compute_file_cache_key()` 使用 `.encode("ascii")` 导致开启 `--cache` 扫描含中文/Unicode 文件名仓库时抛出 `UnicodeEncodeError` 的崩溃缺陷（改为 UTF-8）；
  - 扩展 `CodeSecurityScanner` 覆盖 `.mjs` 与 `.cjs` 现代 Node.js 模块的 SAST 与跨语句污点扫描。
- **`openguard cloc` Python 三引号文档字符串与 `.github` 目录统计修复（Round #28）**：
  - 修复 `loc_counter.count_file_loc()` 因 `("'''", '"""')` 起始/结束符判定逻辑缺陷导致 `"""..."""` 文档字符串未计入注释行及 `'''...'''` 多行文档字符串无法闭合的统计错误；
  - 修复 `count_repository_loc()` 使用 `not d.startswith(".git")` 误跳过 `.github/workflows` 的问题（改为精确排除 `.git`）。
- **2025–2026 CVE Call-Graph 可达性映射与评分权重边界保护（Round #27）**：
  - 为 `ReachabilityAnalyzer.VULNERABLE_CVE_SYMBOLS` 补全 `CVE-2026-67319`/`CVE-2026-67313`（Axios）与 `CVE-2025-55182`/`CVE-2025-66478`（React RSC/Next.js）危险调用符号，精准触发函数级 `call_reachable` 与 CycloneDX VEX `exploitable` 研判；
  - 加固 `ScoringEngine` 权重归一化逻辑，支持部分维度覆盖并防止负数或全零权重导致总分失真。
- **Git Diff 增量行号解析与多仓批量审计配置继承修复（Round #26）**：
  - 修复 `baseline.get_git_diff_added_lines()` 在遇到已删除文件（`+++ /dev/null`）未重置 `current_file` 及 Windows 下中文路径八进制转义（补充 `-c core.quotepath=false`）的缺陷；
  - 修复 `PortfolioAuditor.audit_repositories()` 未加载各子仓库 `.openguard.yml` 完整配置（权重/阈值/策略）的问题。
- **PyPI PEP 503 仿冒误报消除、OSV 分批查询与依赖修复路径防穿越（Round #25）**：
  - 修复 `VulnScanner` 对 PyPI 等价命名（如 `python_dotenv` vs `python-dotenv`）误报为 1-编辑距离 Typosquatting 的问题，并将在线 `OSV.dev` 批量查询升级为按 60 组件自动分块遍历，避免大仓截断；
  - 为 `DependencyRemediator` 补充 `fpath.is_relative_to(root)` 路径穿越防护。
- **npm 内联/联动脚本链追踪与 Policy PEP 503 包名归一化（Round #24）**：
  - 扩展 `InstallScriptScanner` 支持拦截 `package.json` 生命周期钩子内的 `node -e` / `python -c` 高危内联执行，以及联动调用的本地 `.sh` / `.py` 窃密与 AI CLI 劫持脚本；
  - 修复 `PolicyEngine` `denied_packages` 未对 PyPI 包名执行 PEP 503（`-`/`_`/`.`）归一化导致策略绕过的边界缺陷。
- **自动脱敏重构 RHS 精确定位与敏感私钥文件卫生加固（Round #23）**：
  - 修复 `SecretRemediator` 处理 Python 字典/JSON 键值对（如 `"openai_api_key": "sk-..."`）时误将左侧键名当作密钥替换导致语法破坏的缺陷，并新增 `.env*` 未加引号凭据值的自动脱敏重构支持；
  - 扩展 `IaCScanner` 敏感提交物防线（`OG-HYG-001`）覆盖 `privkey.pem`、`private.pem`、`private.key`、`id_rsa.key` 与 `*.ovpn`（继续放行 `ca.pem` 等公共证书）。
- **多阶段 Dockerfile 审计、SQLite WAL 并发与 PDF 报告健壮性修复（Round #22）**：
  - 修复 `DockerfileScanner` 多阶段构建未在新 `FROM` 阶段重置 `USER` 导致最终 `root` 阶段漏报 `OG-DOCKER-002`、误报 `FROM <stage_alias>` 为未锁镜像以及带端口私有仓库（`registry:5000/org/app`）漏报 `OG-DOCKER-001` 的缺陷；
  - 为 `AuditHistoryStore` 启用 SQLite `WAL` 模式、`busy_timeout=5000` 与异常 `rollback()` 保护，提升 Web 并发读写稳定性；
  - 修复 `pdf_reporter.py` 在 `dimensions` 为空时 ReportLab 图表崩溃的边界隐患，并在中文 PDF 报告新增第 7 节 **EU CRA / NIST SSDF / OWASP SCVS 国际供应链合规映射表**。
- **CycloneDX `bom-ref` 一致性与 GitLab CI 安全规则加固（Round #21）**：
  - 修复 `render_cyclonedx()` 当组件缺少 `purl` 时 `dependencies[].dependsOn` / `vulnerabilities[].affects[].ref` 与 `components[].bom-ref` 不一致的缺陷，并更新 SARIF `informationUri` 为校内仓库地址；
  - 修复 `CIWorkflowScanner._scan_gitlab_ci()` 漏报未指定标签镜像（如 `image: python`，隐式等同 `:latest`）的问题，并补齐 GitLab CI `OG-CI-008`（`printenv | base64` / `env | base64` 日志凭据转储）检测。
- **ML Pickle 反序列化与 AIBOM 覆盖盲区修复（Round #20）**：
  - 修复 `MLModelScanner.inspect_pickle_bytes()` 未追踪 `MEMOIZE`/`BINPUT`/`BINGET` 备忘录操作码导致协议 4/5 备忘录混淆 `STACK_GLOBAL` 绕过的问题，并补充 `marshal.loads` / `types.FunctionType` 高危原语；
  - 修复 `aibom.py` 受默认 `*.bin` 排除规则影响跳过 `pytorch_model.bin` 等 PyTorch 二进制权重的问题，新增 PyTorch/Pickle `.bin` 头识别与 `grok-*` 模型支持。
- **跨 Python 版本（3.10–3.14）与校内 GitLab CI（`git.hust.edu.cn`）稳定性加固**：
  - 修复 `load_config()` / `load_ignore_patterns()` 传入 `str` 路径时报 `TypeError` 的边界缺陷；
  - 修复 `OpenGuardAuditor._audit_remote_repo()` 临时目录清理使用 Python 3.12 专属 `shutil.rmtree(..., onexc=...)` 导致 Python 3.11 CI 报错的兼容问题，改为 `_safe_rmtree()` 跨版本兼容；
  - 为 `dependency_parser.py` / `license_analyzer.py` 增加 Python 3.10 `tomli` 回退与守卫（同步更新 `pyproject.toml`）；
  - 修复 `OpenGuardAuditor._audit_local_path()` 在复用实例或通过 `MCP Server` / `Web AutoFix` / `cli sbom` / `cli compliance` 调用时忽略 `.openguard.yml` 策略配置或原地修改 `base_config` 的问题；
  - 修复 Windows 下 `mcp_server.run_stdio_server()` 与 `cli` stderr 的 UTF-8 编码兼容，并为 `autofix`/`baseline`/`attest`/`sbom`/`sbom-diff`/`sbom-score`/`cloc`/`batch` 补齐无效路径退出码 `2` 校验；
  - 清理 `requirements.txt` 中未使用的 `python-docx` 依赖以加速 `git.hust.edu.cn` `python:3.11-slim` CI 构建，升级 `.gitlab-ci.yml` 增加合规与态势体检门禁，并修复 `HookInstaller` 生成的 GitHub Actions 模板 40 位 SHA 锁定与 pre-commit 提示参数错误（移除不存在的 `--dry-run`）。

### Added
- **Web 工作台 AIBOM 资产台账与导出对齐（Round #20）**：Web 总览页新增 **CycloneDX 1.6 AIBOM 资产台账面板**，导出菜单与后端同步新增 `/api/export/{scan_id}/aibom`；
- **Web 工作台与导出接口对齐**：Web 导出菜单新增 `SLSA v1.0 完整度证明` 与 `EU CRA / NIST SSDF 合规报告 (JSON)`（`/api/export/{scan_id}/compliance`），`AutofixRequest` 支持 `allow_major` 开关并返回 `breaking_warnings`/`skipped_breaking`，修复版本徽章动态同步与 `OG-ML-`/`OG-HYG-`/`OG-TAINT-` 分类标签映射。
- **CycloneDX 1.6 AI 物料清单 (AIBOM / ML-BOM) 静态发现引擎 (`aibom.py` + `openguard aibom` + `/api/aibom`)**：对标 OWASP CycloneDX 1.6 与 `cdxgen aibom`，零执行静态发现仓库内 SafeTensors/GGUF/ONNX/PyTorch 本地模型权重（带 SHA-256 摘要与安全格式标识）、HuggingFace 模型/数据集调用（含 `revision` 锁定检查）与主流 LLM API 调用，输出标准 CycloneDX 1.6 ML-BOM JSON（含 `modelCard`）。
- **Web 工作台国际合规映射面板 (`index.html` + `app.js`)**：在总览页自动展示 EU CRA / NIST SSDF / OWASP SCVS 8 项合规控制项达标率与证据。
- **AI/ML 模型权重反序列化扫描器与 ML 框架 SAST（对标 Protect AI ModelScan / Fickling / OWASP LLM03）**：新增零依赖、零执行静态反汇编引擎 `MLModelScanner`（`OG-ML-001`，支持原始 Pickle 协议 0–5 与 PyTorch ZIP 权重内 `data.pkl`），以及 `torch.load` 缺 `weights_only=True`（`OG-SAST-ML-001`）、HuggingFace `trust_remote_code=True`（`OG-SAST-ML-002`）与 `np.load(allow_pickle=True)`（`OG-SAST-ML-003`）AST 审计规则。
- **MCP Server 扩展至 7 项工具**：新增 `evaluate_compliance`，向 AI 编程助手直接暴露 EU CRA / NIST SSDF / OWASP SCVS 合规评估能力。
- **EU CRA / NIST SSDF / OWASP SCVS 供应链合规映射引擎 (`compliance.py` + `openguard compliance` + `/api/compliance/{scan_id}`)**：对标 Endor Labs / Trivy 合规体系，自动将 SBOM NTIA 评分、Call-Graph VEX 研判、CISA KEV、`SECURITY.md`、零凭据泄露与 SAST/IaC 防线映射为 8 项国际监管控制项（`OG-CMP-01`–`08`），支持 `--json`、Markdown 导出、`--fail-on-noncompliant` 门禁及内嵌至审计报告第 9 节。
- **敏感提交产物与容器镜像凭据打包防线 (`OG-HYG-001` / `OG-HYG-002` / `OG-DOCKER-006`)**：拦截误提交的二进制证书库（`.p12`/`.pfx`/`.jks`/`.keystore`）、SSH 私钥、`.pypirc`/`.netrc`、运行时 `.env`（自动放行模板文件）以及 Dockerfile `COPY`/`ADD` 凭据打包进镜像层。
- **6 生态依赖自动安全升级与跨主版本保护 (`DependencyRemediator` + `openguard autofix --deps --no-major`)**：对标 OSV-Scanner V2 Guided Remediation 与 Renovate，在原有 PyPI/npm 基础上新增 `go.mod`、`Cargo.toml` 与 `pom.xml` 自动升级支持，内置 `[BREAKING MAJOR]` 破坏性主版本预警与 `--no-major` 跳过保护。
- **可复现密钥检测基准集扩容至 260 条 (`benchmarks/`)**：新增 OpenRouter/xAI 密钥、Supabase `service_role` vs 公开 `anon` JWT、真/假 Base62 CRC32 GitHub PAT 样本，实测保持 `F1 = 1.0000 / FPR = 0.0000`（纯正则基线 FPR 为 `67.86%`）。
- **GuardDog / Shai-Hulud / s1ngularity / tj-actions 2025–2026 供应链蠕虫行为防线 (`InstallScriptScanner` & `CIWorkflowScanner`)**：新增 Python `.pth` 启动持久化后门检测（`OG-SUP-PY-002`）、`setup.py` `cmdclass` 覆写与凭据外传关联检测（`OG-SUP-PY-003`）、npm `postinstall` 联动本地 JS 脚本追踪以拦截 s1ngularity/Nx 风格 AI CLI 越权劫持（`OG-SUP-NPM-004`）与凭据外发（`OG-SUP-NPM-005`），以及 `tj-actions`/`reviewdog` 可变标签投毒告警（`OG-CI-007`, `CRITICAL`）和 CI 日志凭据转储拦截（`OG-CI-008`）。

## [1.4.0] - 2026-11-22

### Added
- **2025–2026 AI 网关/云原生凭据检测扩容（46 → 54 条）与 Supabase JWT 角色智能判别（对标 GitHub Secret Scanning / TruffleHog / Kingfisher / GitGuardian）**：新增 OpenRouter (`OG-SEC-045`)、xAI Grok (`OG-SEC-046`)、Perplexity (`OG-SEC-047`)、Vercel Blob (`OG-SEC-048`)、LangSmith (`OG-SEC-049`)、Linear (`OG-SEC-050`)、Supabase Secret/PAT (`OG-SEC-044`) 与 Anthropic Admin/OAuth 扩展支持，扩展国产大模型上下文词表（豆包/火山方舟 Ark/混元/阶跃星辰/Mistral/Cohere）；解码 JWT 载荷精准区分 `service_role` 致命管理员泄露（`OG-SEC-043`, `CRITICAL`）与客户端公开 `anon` Key（零误报抑制）。
- **MCP Server 6 工具扩容与 Web 工作台态势/SBOM 质量面板（对标 Snyk/Semgrep MCP & Dependency-Track v5）**：`openguard mcp` 新增 `diagnose_repo_posture`（7 项仓库防线自检）与 `evaluate_sbom_quality`（NTIA 7 要素质量评分）工具；Web 后端新增 `GET /api/doctor` 与 `GET /api/sbom-quality/{scan_id}`，并在前端总览页与 SBOM 页同屏展示实时诊断与合规评分；同步刷新 `docs/INSTALLATION_AND_USAGE.md` 与 `README.md`。
- **开发者体验与 CLI 机器可读契约升级 (`dx.py` + `openguard init` / `openguard doctor` / `scan --json --audit-mode`)**：对标 Biome / Ruff / Snyk / Trivy，新增自动技术栈探测与幂等仓库初始化（`openguard init`）、7 项环境与供应链就绪度诊断（`openguard doctor`）、纯净 stdout JSON 输出（`--json`，错误/通知分流 stderr）、非阻塞观察模式（`--audit-mode`）以及标准 `0/1/2/3` 分级退出码协议；同步刷新 `docs/ARCHITECTURE.md` 至 v1.3+ 全景架构。
- **SBOM Diff 供应链漂移检测 & NTIA 质量评分器 (`sbom_tools.py` + `openguard sbom-diff` / `openguard sbom-score`)**：对标 GitHub Dependency Review Action 与 `sbomqs`，支持对比两份 CycloneDX SBOM 的组件变更、Copyleft 许可证漂移与新增漏洞（`--fail-on-drift`），并依据 7 项 NTIA/CISA 最小要素对 SBOM 进行 0–10.0 质量打分（`--min-score`）。
- **2025–2026 离线高危 CVE & CISA KEV 情报扩容**：新增 React RSC (`CVE-2025-55182`)、Next.js (`CVE-2025-66478`)、Brotli HTTP2Shell (`CVE-2026-111497`) 与 Axios (`CVE-2026-67313`/`CVE-2026-67319`) 检测及 KEV/EPSS 评分。
- **7 语言系统级 SAST 扩展（对标 CodeQL / SpotBugs / Cppcheck / Clippy）**：新增 Java（`OG-SAST-JAVA-001`–`003`：反序列化/`Runtime.exec`/XXE）、C/C++（`OG-SAST-CPP-001`–`002`：`gets`/`strcpy`/`system`）与 Rust（`OG-SAST-RS-001`–`003`：`transmute`/Shell 命令/缺 `// SAFETY:` 的 `unsafe` 块）静态规则。
- **组织/竞赛级多仓组合审计与 JSONL 流式输出 (`PortfolioAuditor` + `openguard batch`)**：一键批量扫描目录下多个仓库，支持流式 JSONL 导出（`--jsonl-out`）、Portfolio 排行榜 Markdown（`--md-out`）与 `--fail-on-gate` 门禁。
- **JavaScript / TypeScript 跨语句污点分析引擎 (`JSTaintAnalyzer`)**：对标 Semgrep JS / CodeQL，追踪 Express/Next.js/Node.js 外部输入与对象解构变量流入 `child_process.exec`（`OG-TAINT-JS-001`）、XSS（`OG-TAINT-JS-002`）、SSRF（`OG-TAINT-JS-003`）、`fs` 路径穿越（`OG-TAINT-JS-004`）与原型链污染（`OG-TAINT-JS-005`），自动识别常见净化器与守卫。
- **基于 SHA-256 内容哈希的增量文件扫描缓存 (`IncrementalScanCache` + `--cache`)**：对标 Ruff `.ruff_cache` / ESLint `--cache`，采用 `文件内容 + 配置指纹 + 工具版本` 复合键跳过未变更文件并保证零脏缓存。

## [1.3.0] - 2026-11-22

### Added
- **锁文件防篡改/降级守卫 (`InstallScriptScanner`) & OpenSSF Scorecard 仓库卫生**：检测 `package-lock.json` 中明文 `http://` 源降级（`OG-SUP-LOCK-001`）及缺失/弱 `sha1` 完整性哈希（`OG-SUP-LOCK-002`）；本仓库新增 `.github/dependabot.yml` 与 `.github/CODEOWNERS` 对齐 OpenSSF Scorecard 最佳实践。
- **自适应多线程并发扫描 (`ThreadPoolExecutor`)**：`SecretScanner` 与 `CodeSecurityScanner` 在文件数 ≥ 16 时自动启用线程池并发扫描（可通过 `.openguard.yml` `max_workers` 配置），兼顾大仓性能与结果确定性顺序。
- **声明式 Policy-as-Code 与自定义 YAML 规则引擎 (`PolicyEngine`，对标 Semgrep / FOSSA / OPA)**：支持自动加载 `.openguard/rules/*.yml` 与 `.openguard.yml` 中的 `custom_sast_rules`，并支持声明式 `policy.denied_licenses`、`policy.allowed_licenses` 与 `policy.denied_packages` 合规门禁。
- **HTML / PDF 离线报告同步升级**：HTML 报告新增 `[P0-P3]` KEV/EPSS/Call-Graph 徽章及 CI/Dockerfile/IaC/AI/污点/策略独立标签；中文 PDF 报告首屏新增 Quality Gate 门禁执行摘要表与优先级/可达性列。
- **CISA KEV & EPSS 风险优先级分级（对标 Dependency-Track / Wiz / Grype）**：新增 `in_cisa_kev`、`epss_score` 与 `P0`–`P3` 风险分级矩阵（融合 CISA KEV、EPSS 概率与 Call-Graph 可达性），并透出至 CycloneDX 1.5、PR 评审评论与 Web 工作台。
- **云原生 IaC 安全审计器 (`IaCScanner`，对标 Checkov / Trivy Config)**：新增 9 项静态规则（`OG-IAC-001`–`OG-IAC-009`），覆盖 `docker-compose.yml`、Kubernetes YAML 与 Terraform `*.tf` 常见高危误配置。
- **Python 跨语句 AST 污点传播分析引擎 (`PythonTaintAnalyzer`)**：对标 Semgrep Taint Mode，在函数与模块作用域内追踪外部用户输入（`request.args/form/json/values`、`sys.argv`、`input`）经变量赋值/拼接流入 SQL 注入（`OG-TAINT-PY-001`）、命令注入（`OG-TAINT-PY-002`）、SSRF（`OG-TAINT-PY-003`）与路径穿越（`OG-TAINT-PY-004`），并内置 `int`/`shlex.quote`/`os.path.basename`/`is_relative_to` 等净化器降噪。
- **SLSA v1.0 Provenance & in-toto v1 证明导出与防篡改校验 (`slsa_provenance.py`)**：支持 `--format slsa`、Web `/api/export/{scan_id}/slsa` 与 `openguard attest generate|verify`，自动对仓库清单文件生成 SHA-256 密码学摘要并嵌入 SBOM `resolvedDependencies`。
- **10 生态 SBOM 扩展（对标 Syft / OSV-SCALIBR）**：新增 GitHub Actions 工作流（`pkg:githubactions`）、`go.sum`、`Gemfile.lock`（RubyGems）、`composer.lock`（含许可证与传递边）及 `.NET *.csproj`（NuGet）解析器。
- **Web 工作台与 API 对齐（对标 Socket / Dependency-Track / Snyk）**：新增 3 级 Call-Graph/VEX 状态徽章、`CI / 容器 / AI 安全` 独立筛选标签、Web 端一键依赖升级（`fix_deps` Diff 预览/应用）、`PR / MR 评审评论` 导出以及实时检测台 Go/`.cursorrules` 场景支持；同步修复 Windows `NO_PROXY=[::1]` 下 OSV 客户端初始化兼容性。
- **AI 供应链安全审计器 (`AIConfigSecurityScanner`)**：检测隐藏 Unicode Tag Block (`U+E0000–U+E007F`) 隐写并自动解码载荷预览（`OG-AI-001`）、Trojan Source 双向控制符与零宽字符混淆（`OG-AI-002`）、`.cursorrules`/`CLAUDE.md`/`AGENTS.md` 间接提示词注入后门（`OG-AI-003`）以及 `.mcp.json` 配置投毒与未锁版本 `npx`/`uvx` Rug-Pull 风险（`OG-AI-004`）。
- **离线 CRC32 凭据校验与 GitLab Routable Token 支持**：新增 GitHub (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`) 与 npm (`npm_`) Token 的 Base62 CRC32 离线校验（真实凭据置信度跃升并标记 `verified_crc32_checksum`，测试/文档中的伪造 Token 自动降噪过滤），并修复 GitLab 17+ 多段式 Routable Token（含 `.01.`）匹配截断问题。

## [1.2.0] - 2026-11-21

### Added
- **CI/CD 供应链安全审计器 (`CIWorkflowScanner`)**：对标 OpenSSF Scorecard / Zizmor，静态审计 `.github/workflows/*.yml` 与 `.gitlab-ci.yml`，检出未锁定 40 位 Commit SHA 的第三方 Action、过宽/缺失的 `GITHUB_TOKEN permissions`、`pull_request_target` 不受控 PR 检出、`${{ github.event.* }}` 脚本注入与 `curl | sh` 管道执行；同时完成 OpenGuard 自家工作流 SHA 锁定与 GitHub Code Scanning SARIF 上传加固。
- **函数调用级可达性与自动 CycloneDX VEX (`ReachabilityAnalyzer` + `sarif_sbom_reporter`)**：在导入级基础上增加 AST 别名追踪与危险符号调用点分析（区分为 `call_reachable` / `import_only` / `unreachable` 三档，并精准识别 `yaml.safe_load` / `Loader=SafeLoader`），自动在 CycloneDX 1.5 中生成 VEX `analysis` 声明（`exploitable` / `in_triage` / `not_affected` + `code_not_reachable`），并修复 SARIF 漏洞定位到真实依赖清单文件。
- **现代锁文件解析与容器安全扫描 (`DockerfileScanner`)**：新增 `uv.lock`、`poetry.lock`、`yarn.lock`、`pnpm-lock.yaml` 精确传递依赖解析；新增 `Dockerfile` 安全审计（`:latest` / 未锁标签、root 运行、构建期 `curl | sh`、`ENV/ARG` 硬编码密钥、`ADD http`）以及 Go SAST 规则（`InsecureSkipVerify`、`exec.Command("sh", "-c")`、弱哈希）。
- **Diff-Aware PR 增量扫描、基线管理与 PR 评论导出**：支持 `--diff <base_ref>` 增量审计、`openguard baseline create` + `--baseline` 存量债务静默机制、`--format pr-comment` 紧凑 PR 评审 Markdown；同步修复 `--staged` 模式下保留全文件 AST 上下文过滤。
- **漏洞依赖一键安全升级 (`openguard autofix --deps`)**：自动针对 `requirements.txt` / `pyproject.toml` / `package.json` 生成最小安全版本升级 Diff 并支持 `--apply` 写入与 `.openguard_backup` 备份。
- **面向 AI 编程助手的内置 MCP Server (`openguard mcp`) 与 `.pre-commit-hooks.yaml`**：零额外依赖实现 JSON-RPC 2.0 stdio MCP 服务，暴露 `audit_repository`、`audit_code_snippet`、`check_package_safety`（含 AI 幻觉包 Slopsquatting 防护）与 `generate_pr_comment`；新增 `.pre-commit-hooks.yaml` 实现全网 GitHub 仓库 10 秒零配置接入。

## [1.1.0] - 2026-11-20

### Added
- **CVE 源码级可达性分析 (`ReachabilityAnalyzer`)**：跨 Python AST / JS / Go 静态追踪包导入与别名映射（如 `PyYAML -> yaml`），区分“源码实际可达漏洞”与“未直接引用依赖噪音”。
- **安装脚本供应链投毒拦截 (`InstallScriptScanner`)**：静态审计 `package.json` 生命周期钩子（`postinstall`/`preinstall`）及 `setup.py` AST 中的远端下载管道执行、Base64 混淆载荷与系统命令调用。
- **确定性质量门禁引擎 (`QualityGate`)**：基于 5 项硬性门禁条件（工作区零密钥、历史零密钥、零可达高危 CVE、零强传染冲突、零投毒脚本）输出明确的 `PASSED / FAILED` 发布准入判定。
- **应急响应 Runbook 与在线 Triage 闭环**：每条秘密告警均附 3 步处置剧本；新增 `/api/file-context`（带路径穿越防御与凭据自动掩码）及 `/api/triage/ignore` 一键标记行内豁免。
- **全新极简工程风 Web 工作台**：采用 Light-First 浅色默认设计（含 Linear Zinc 深色模式切换）、SonarQube 风格质量门禁横幅、Socket.dev 风格分段指标条、GitHub 安全风格 Master-Detail 分栏代码溯源器与全局 `Ctrl+K` 命令面板。

## [1.0.0] - 2026-11-20

### Added
- **FastAPI 可视化 Web 审计工作台 (`openguard serve`)**：内置评分仪表盘、五维合规雷达图、SVG 依赖拓扑图、Live Snippet 实时代码检测台、AutoFix Diff 预览/应用、SQLite 历史台账与 Before/After 整改前后对比视图。
- **可复现 Benchmark 基准测试套件 (`benchmarks/`)**：构建 220 条标注测试集（100 正例 + 120 误报诱饵），量化对比纯正则、纯信息熵与 OpenGuard 三阶混合引擎。
- **跨平台报告导出一键全覆盖**：支持交互式单文件 HTML、中文排版 PDF（ReportLab）、SARIF 2.1.0、CycloneDX 1.5 SBOM、SPDX 2.3、Markdown 与 SVG 状态徽章。
- **内置代码统计命令 (`openguard cloc`)**：支持多语言有效代码行数统计与排除口径审计。

## [0.8.0] - 2026-11-16

### Added
- **自动化脱敏重构与治理生成 (`openguard autofix`)**：支持 Python/JS/YAML/ENV 硬编码密钥剥离至 `.env.example`，并支持 MIT / Apache-2.0 / 木兰宽松许可证（MulanPSL-2.0）等 6 类工程文档生成。
- **Git 防线与 CI 模板生成 (`openguard hook`)**：支持本地 `pre-commit` 提交拦截钩子、适配 `git.hust.edu.cn` 的 `.gitlab-ci.yml` 及 GitHub Actions 工作流。

## [0.5.0] - 2026-11-12

### Added
- **多生态依赖解析与许可证传染性推导**：覆盖 PyPI / npm / Go / Maven / Rust / C++ / PHP 7 大生态，基于 `NetworkX` 构建依赖有向图并支持 GPL/AGPL/LGPL 传播路径溯源。
- **供应链漏洞与投毒检测**：整合离线高频 CVE 知识库、OSV.dev 批量接口及 Levenshtein 仿冒包（Typosquatting）启发式识别。
- **Python AST SAST 与工程治理评分**：覆盖 `CWE-95/502/78/89/295/327/489/732/79` 高危模式及 12 项开源工程治理检查。

## [0.1.0] - 2026-11-08

### Added
- **三阶混合敏感信息检测引擎**：实现 46 条高危凭据规则 + Shannon 信息熵与占位符过滤 + Python AST 语义上下文降噪，支持 Git 历史 Commit 幽灵密钥回溯与暂存区增量扫描。
