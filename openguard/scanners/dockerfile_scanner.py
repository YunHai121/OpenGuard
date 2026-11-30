"""Trivy & Hadolint-inspired Dockerfile static security & supply-chain scanner."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List, Optional

from openguard.config import DEFAULT_EXCLUDE_DIRS, is_path_excluded
from openguard.models import CodeSecurityFinding, Severity
from openguard.utils.entropy import is_likely_placeholder

FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([A-Za-z0-9_.\-]+))?", re.I)
USER_RE = re.compile(r"^\s*USER\s+([^\s#]+)", re.I)
ADD_URL_RE = re.compile(r"^\s*ADD\s+(?:--\S+\s+)*https?://", re.I)
ENV_SECRET_RE = re.compile(
    r"^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Za-z0-9_]*|(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Za-z0-9_]*)\s*(?:=|\s+)\s*['\"]?([^'\"\s#]+)['\"]?",
    re.I,
)
ENV_ARG_LINE_RE = re.compile(r"^\s*(?:ENV|ARG)\s+(.+)$", re.I)
ENV_SECRET_PAIR_RE = re.compile(
    r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Za-z0-9_]*|(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Za-z0-9_]*)\s*=\s*['\"]?([^'\"\s#]+)['\"]?",
    re.I,
)
PIPE_SHELL_RE = re.compile(
    r"(?:curl|wget)\s+[^|\n]*\|\s*(?:(?:sudo|env)\s+)?(?:/[\w/.-]*/)?(?:sh|bash|zsh|dash|ash|python3?|pwsh|powershell)\b",
    re.I,
)
COPY_SECRET_FILE_RE = re.compile(
    r"^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*[^\n]*(?:^|[\s/\"'])"
    r"(?:\.env(?:\.(?:prod|production|local|staging|dev))?|\.npmrc|\.pypirc|id_rsa|id_ed25519|[A-Za-z0-9_.\-]+\.(?:pem|key|p12|pfx|jks))(?=$|[\s/\"'])",
    re.I,
)
SAFE_ENV_TEMPLATE_RE = re.compile(r"\.env\.(?:example|sample|template|dist|test)\b", re.I)
RUN_SUDO_RE = re.compile(r"^\s*RUN\b.*\bsudo\b", re.I)
RUN_CHMOD_WORLD_RE = re.compile(r"^\s*RUN\b.*\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx|o\+w)\b", re.I)
RUN_SETUID_RE = re.compile(r"^\s*RUN\b.*\bchmod\s+(?:-[A-Za-z]+\s+)*(?:[ugoa]*\+s|[2467][0-7]{3})\b", re.I)
EXPOSE_RISKY_PORT_RE = re.compile(r"^\s*EXPOSE\s+.*\b(22|23|3389)(?:/(?:tcp|udp))?\b", re.I)


class DockerfileScanner:
    """Scans Dockerfile manifests for container supply-chain and privilege misconfigurations."""

    @staticmethod
    def is_dockerfile(filename: str) -> bool:
        low = filename.lower()
        return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")

    def scan_repository(
        self,
        root_path: Path,
        exclude_patterns: Optional[List[str]] = None,
    ) -> List[CodeSecurityFinding]:
        root = Path(root_path).resolve()
        if root.is_file():
            if self.is_dockerfile(root.name):
                return self.scan_file(root, root.parent)
            return []

        excludes = exclude_patterns or []
        findings: List[CodeSecurityFinding] = []
        for dirpath, dirnames, filenames in os.walk(root):
            try:
                rel_dir = Path(dirpath).resolve().relative_to(root).as_posix()
            except ValueError:
                dirnames[:] = []
                continue
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d not in DEFAULT_EXCLUDE_DIRS
                and not is_path_excluded(f"{rel_dir}/{d}/" if rel_dir != "." else f"{d}/", excludes)
            ]
            for fname in sorted(filenames):
                if not self.is_dockerfile(fname):
                    continue
                fpath = Path(dirpath) / fname
                rel = fpath.relative_to(root).as_posix()
                if not is_path_excluded(rel, excludes):
                    findings.extend(self.scan_file(fpath, root))
        return findings

    def scan_file(self, fpath: Path, root: Path) -> List[CodeSecurityFinding]:
        try:
            content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        try:
            rel = fpath.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = fpath.name
        return self.scan_content(content, rel)

    def scan_content(self, content: str, rel: str) -> List[CodeSecurityFinding]:
        lines = content.splitlines()
        logical_lines: List[tuple[int, str]] = []
        buf = ""
        buf_start = 1
        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not buf:
                if not stripped or stripped.startswith("#"):
                    continue
                buf_start = idx
                buf = raw
            else:
                if stripped.startswith("#"):
                    continue
                buf = f"{buf} {stripped}"
            if buf.rstrip().endswith("\\"):
                buf = buf.rstrip()[:-1].rstrip()
                continue
            logical_lines.append((buf_start, buf))
            buf = ""
        if buf:
            logical_lines.append((buf_start, buf))

        findings: List[CodeSecurityFinding] = []
        last_user: Optional[str] = None
        last_user_line: int = 1
        has_from = False
        last_stage_from_line = 1
        stage_users: dict[str, Optional[str]] = {}
        current_stage_alias: Optional[str] = None

        for idx, raw in logical_lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or "openguard: ignore" in stripped.lower():
                continue

            # 1. FROM unpinned / :latest & multi-stage USER reset
            m_from = FROM_RE.match(raw)
            if m_from:
                has_from = True
                last_stage_from_line = idx
                img = m_from.group(1)
                alias = m_from.group(2)
                img_key = img.lower()
                is_prior_stage = img_key in stage_users
                last_user = stage_users.get(img_key) if is_prior_stage else None
                current_stage_alias = alias.lower() if alias else None
                if current_stage_alias:
                    stage_users[current_stage_alias] = last_user

                if not is_prior_stage and img_key != "scratch" and not img.startswith("$"):
                    if "@sha256:" not in img:
                        tail = img.rsplit("/", 1)[-1]
                        if ":" not in tail or img_key.endswith(":latest"):
                            findings.append(
                                CodeSecurityFinding(
                                    rule_id="OG-DOCKER-001",
                                    rule_name="Unpinned or :latest Container Base Image",
                                    cwe_id="CWE-1104",
                                    severity=Severity.MEDIUM,
                                    file_path=rel,
                                    line_number=idx,
                                    snippet=stripped[:180],
                                    description=f"基础镜像 `{img}` 未锁定具体版本或使用了 `:latest`，存在构建漂移与上游镜像投毒风险。",
                                    remediation="将基础镜像锁定到明确语义化版本或不可变摘要（如 `python:3.11.10-slim@sha256:...`）。",
                                )
                            )

            # 2. USER tracking
            m_user = USER_RE.match(raw)
            if m_user:
                last_user = m_user.group(1).strip().lower()
                last_user_line = idx
                if current_stage_alias:
                    stage_users[current_stage_alias] = last_user

            # 3. RUN curl | sh
            if PIPE_SHELL_RE.search(raw):
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-003",
                        rule_name="Unverified Remote Script Pipe-to-Shell in Dockerfile",
                        cwe_id="CWE-829",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description="Dockerfile 构建阶段直接将远程脚本管道输入 Shell 执行，缺少完整性校验。",
                        remediation="先下载并校验 SHA256 后执行，或通过锁定版本的系统包管理器安装。",
                    )
                )

            # 4. ENV / ARG hardcoded secret (supports both space-separated and multi-key KEY=VAL lines)
            m_env_line = ENV_ARG_LINE_RE.match(raw)
            if m_env_line:
                pair_matches = list(ENV_SECRET_PAIR_RE.finditer(m_env_line.group(1)))
                if pair_matches:
                    for mp in pair_matches:
                        var_name, val = mp.group(1), mp.group(2)
                        is_ph, _ = is_likely_placeholder(val)
                        if not val.startswith("$") and not is_ph:
                            findings.append(
                                CodeSecurityFinding(
                                    rule_id="OG-DOCKER-004",
                                    rule_name="Hardcoded Secret in Dockerfile ENV/ARG",
                                    cwe_id="CWE-798",
                                    severity=Severity.CRITICAL,
                                    file_path=rel,
                                    line_number=idx,
                                    snippet=f"{var_name}=****",
                                    description=f"Dockerfile 通过 ENV/ARG 硬编码敏感变量 `{var_name}`，该凭据会永久固化在容器镜像层历史 (`docker history`) 中。",
                                    remediation="使用 Docker BuildKit `--mount=type=secret` 或运行时环境变量注入，切勿写入镜像层。",
                                )
                            )
                else:
                    m_sec = ENV_SECRET_RE.match(raw)
                    if m_sec:
                        var_name, val = m_sec.group(1), m_sec.group(2)
                        is_ph, _ = is_likely_placeholder(val)
                        if not val.startswith("$") and not is_ph:
                            findings.append(
                                CodeSecurityFinding(
                                    rule_id="OG-DOCKER-004",
                                    rule_name="Hardcoded Secret in Dockerfile ENV/ARG",
                                    cwe_id="CWE-798",
                                    severity=Severity.CRITICAL,
                                    file_path=rel,
                                    line_number=idx,
                                    snippet=f"{var_name}=****",
                                    description=f"Dockerfile 通过 ENV/ARG 硬编码敏感变量 `{var_name}`，该凭据会永久固化在容器镜像层历史 (`docker history`) 中。",
                                    remediation="使用 Docker BuildKit `--mount=type=secret` 或运行时环境变量注入，切勿写入镜像层。",
                                )
                            )

            # 5. ADD remote URL
            if ADD_URL_RE.match(raw):
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-005",
                        rule_name="Unverified Remote URL in Dockerfile ADD Instruction",
                        cwe_id="CWE-829",
                        severity=Severity.MEDIUM,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description="使用 `ADD http(s)://...` 自动拉取远程文件缺少哈希校验且会自动解压归档。",
                        remediation="改用 `RUN curl -fsSL ... && echo '<sha256> file' | sha256sum -c` 并优先使用 `COPY`。",
                    )
                )

            # 6. COPY/ADD sensitive credential or private key files into container image
            if COPY_SECRET_FILE_RE.match(raw) and not SAFE_ENV_TEMPLATE_RE.search(raw):
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-006",
                        rule_name="Sensitive Credential / Key File Baked into Container Image",
                        cwe_id="CWE-538",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description="Dockerfile 通过 `COPY`/`ADD` 将 `.env`、`.npmrc`/`.pypirc` 或私钥证书文件直接打包进镜像层，极易随镜像分发泄露凭据。",
                        remediation="将敏感文件加入 `.dockerignore`，并在构建期使用 BuildKit `--mount=type=secret` 或运行时挂载 Secret。",
                    )
                )

            # 7. Hadolint DL3004 / Trivy AVD-DS-0010: sudo in RUN
            if RUN_SUDO_RE.match(raw):
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-007",
                        rule_name="Use of sudo in Dockerfile RUN Instruction",
                        cwe_id="CWE-250",
                        severity=Severity.MEDIUM,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description="Dockerfile 构建指令使用 `sudo`，在无 TTY 容器环境中行为不可预测且违背最小权限原则（对标 Hadolint DL3004 / Trivy）。",
                        remediation="在构建阶段明确切换 `USER root` 执行必要安装后，再切换回非特权 `USER`。",
                    )
                )

            # 10. Trivy AVD-DS-0023: SetUID / SetGID privilege escalation in RUN
            if RUN_SETUID_RE.match(raw):
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-010",
                        rule_name="SetUID / SetGID Bit Set in Dockerfile RUN",
                        cwe_id="CWE-732",
                        severity=Severity.HIGH,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description="Dockerfile `RUN` 指令设置了 SetUID/SetGID 权限位（`chmod +s` / `4755`），容器内低权限进程可借此提权为 root。",
                        remediation="移除 SetUID/SetGID 权限位设置，改用最小权限能力（Linux Capabilities）或非特权运行模式。",
                    )
                )

            # 8. Trivy AVD-DS-0012 / Checkov: world-writable chmod 777 / a+rwx
            if RUN_CHMOD_WORLD_RE.match(raw):
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-008",
                        rule_name="World-Writable File Permissions (chmod 777) in Dockerfile",
                        cwe_id="CWE-732",
                        severity=Severity.MEDIUM,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description="Dockerfile 使用 `chmod 777` 或 `a+rwx` 赋予任意用户可写权限，存在容器内本地提权与文件篡改风险（对标 Trivy / Checkov）。",
                        remediation="按最小权限原则设置精确权限（如 `chmod 750` 或 `chmod 640`）并配合 `chown`。",
                    )
                )

            # 9. Hadolint DL3011 / Trivy AVD-DS-0006: EXPOSE management ports (22/23/3389)
            m_exp = EXPOSE_RISKY_PORT_RE.match(raw)
            if m_exp:
                port = m_exp.group(1)
                findings.append(
                    CodeSecurityFinding(
                        rule_id="OG-DOCKER-009",
                        rule_name=f"Risky Management Port {port} Exposed in Dockerfile",
                        cwe_id="CWE-284",
                        severity=Severity.MEDIUM,
                        file_path=rel,
                        line_number=idx,
                        snippet=stripped[:180],
                        description=f"Dockerfile 暴露高危远程管理端口 `{port}`（SSH/Telnet/RDP），扩大容器横向移动与暴力破解攻击面（对标 Hadolint / Trivy）。",
                        remediation="移除管理端口暴露，改用 `docker exec` / `kubectl exec` 或受控跳板机访问容器。",
                    )
                )

        # 6. Final stage running as root
        if has_from and (last_user is None or last_user.split(":", 1)[0] in ("root", "0")):
            target_line = last_user_line if last_user else last_stage_from_line
            findings.append(
                CodeSecurityFinding(
                    rule_id="OG-DOCKER-002",
                    rule_name="Container Runs as Privileged Root User",
                    cwe_id="CWE-250",
                    severity=Severity.HIGH,
                    file_path=rel,
                    line_number=target_line,
                    snippet=lines[target_line - 1].strip()[:180],
                    description="Dockerfile 未切换非特权运行用户（默认以 `root` 身份运行），容器逃逸后风险极大。",
                    remediation="在最终阶段创建并切换至非 root 用户（如 `RUN useradd -r appuser && USER appuser`）。",
                )
            )

        return findings
