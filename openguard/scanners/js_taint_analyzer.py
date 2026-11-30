"""Semgrep-JS / CodeQL-inspired JavaScript & TypeScript Cross-Statement Taint Analyzer.

Tracks untrusted Express / Next.js / Node.js inputs (`req.query`, `req.body`, `req.params`,
`req.headers`, `req.cookies`, `searchParams.get`, `process.argv`) across variable declarations,
object destructuring, template literals, and string/path operations while respecting standard
sanitizers (`DOMPurify.sanitize`, `Number`, `parseInt`, `path.basename`, `encodeURIComponent`).
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from openguard.models import CodeSecurityFinding, Severity

JS_TAINT_SOURCE_RE = re.compile(
    r"\b(?:req\.(?:query|body|params|headers|cookies)|request\.(?:query|body|params|headers|cookies)|"
    r"ctx\.(?:query|params|headers)|ctx\.request\.body|process\.argv)\b|"
    r"\b(?:req\.nextUrl\.searchParams\.get|searchParams\.get|URLSearchParams)\s*\("
)

JS_DESTRUCTURE_RE = re.compile(
    r"(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(?:(?:req|request)\.(query|body|params|headers|cookies)|ctx\.(query|params|headers))\b"
)
JS_ASSIGN_RE = re.compile(
    r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$"
)

JS_SANITIZER_RE = re.compile(
    r"\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|encodeURIComponent|Number|parseInt|parseFloat|"
    r"path\.basename|validator\.escape|xss)\s*\("
)

JS_EXEC_SINK_RE = re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\((.+)\)")
JS_SPAWN_SHELL_RE = re.compile(
    r"\b(?:child_process\.)?(?:spawn|spawnSync|execFile|execFileSync)\s*\(([^,)]+).*\bshell\s*:\s*true\b"
)
JS_XSS_SINK_RE = re.compile(
    r"(?:\bres\.(?:send|end|write)\s*\((.+)\)|document\.write\s*\((.+)\)|"
    r"\.(?:innerHTML|outerHTML)\s*=\s*(.+)|\.insertAdjacentHTML\s*\([^,]+,\s*(.+)\)|"
    r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(.+?)\s*\}\s*\})"
)
JS_SSRF_SINK_RE = re.compile(
    r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|http\.get|https\.get|got)\s*\(([^,)]+)"
)
JS_PATH_SINK_RE = re.compile(
    r"(?:\bfs(?:\.promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|rm)|"
    r"\bres\.(?:sendFile|download))\s*\(([^,)]+)"
)
JS_EVAL_SINK_RE = re.compile(
    r"(?:\beval\s*\((.+)\)|new\s+Function\s*\((.+)\)|\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\(([^,)]+))"
)
JS_PROTO_POLLUTE_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=")
JS_SCOPE_BOUNDARY_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+[A-Za-z_$]|"
    r"^\s*(?:export\s+)?(?:const|let)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:async\s+)?\([^)]*\)\s*=>|"
    r"^\s*(?:app|router)\.(?:get|post|put|delete|patch|use|all)\s*\("
)
JS_PATH_GUARD_STARTSWITH_RE = re.compile(
    r"(?i)(?:resolved|safe|real|target|file|full|abs|candidate)[A-Za-z0-9_$]*\.startsWith\s*\(|"
    r"\.startsWith\s*\(\s*(?:base|root|safe|upload|dir|allowed)[A-Za-z0-9_$]*\b"
)


class JSTaintAnalyzer:
    """Lightweight intraprocedural JavaScript/TypeScript taint analyzer for Express/Next.js/Node."""

    def analyze(self, content: str, file_path: str) -> List[CodeSecurityFinding]:
        lines = content.splitlines()
        findings: List[CodeSecurityFinding] = []
        seen: Set[Tuple[int, str]] = set()
        tainted: Dict[str, str] = {}
        path_guarded = False
        proto_guarded = False

        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")) or "openguard: ignore" in stripped.lower():
                continue

            # Reset intraprocedural guards & local taint at new route/function boundaries
            if JS_SCOPE_BOUNDARY_RE.match(raw):
                tainted = {}
                path_guarded = False
                proto_guarded = False

            # Detect path traversal / prototype pollution guards in surrounding block
            if "path.relative(" in raw or JS_PATH_GUARD_STARTSWITH_RE.search(raw):
                path_guarded = True
            if "__proto__" in raw and ("continue" in raw or "return" in raw or "throw" in raw or "!==" in raw):
                proto_guarded = True

            # 1. Track destructured taint sources: `const { id, url: targetUrl } = req.query`
            m_dest = JS_DESTRUCTURE_RE.search(raw)
            if m_dest:
                fields_raw = m_dest.group(1)
                src_prop = m_dest.group(2) or m_dest.group(3) or "query"
                for field in fields_raw.split(","):
                    part = field.strip().split("=", 1)[0].strip()
                    if not part:
                        continue
                    var_name = part.split(":", 1)[-1].strip()
                    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", var_name):
                        tainted[var_name] = f"req.{src_prop}.{part.split(':', 1)[0].strip()}"
                continue

            # 2. Track standard variable assignments & propagation
            m_assign = JS_ASSIGN_RE.match(raw)
            if m_assign:
                lhs, rhs = m_assign.group(1), m_assign.group(2)
                if not raw.lstrip().startswith(("return ", "throw ", "if ", "while ")):
                    origin = self._expr_taint_origin(rhs, tainted)
                    if origin:
                        tainted[lhs] = origin
                    elif lhs in tainted:
                        # Reassigned to sanitized/constant expression
                        tainted.pop(lhs, None)

            # 3. Inspect Sinks
            # 3a. Command Injection (CWE-78): child_process.exec(tainted) or spawn(..., { shell: true })
            m_exec = JS_EXEC_SINK_RE.search(raw) or JS_SPAWN_SHELL_RE.search(raw)
            if m_exec:
                origin = self._expr_taint_origin(m_exec.group(1), tainted)
                if origin and (idx, "CWE-78") not in seen:
                    seen.add((idx, "CWE-78"))
                    findings.append(
                        CodeSecurityFinding(
                            rule_id="OG-TAINT-JS-001",
                            rule_name="Tainted Node.js Command Injection (child_process.exec)",
                            cwe_id="CWE-78",
                            severity=Severity.CRITICAL,
                            file_path=file_path,
                            line_number=idx,
                            snippet=stripped[:180],
                            description=f"污点追踪发现外部输入 `{origin}` 流入 `child_process.exec/execSync()`，存在远程命令执行 (RCE) 风险。",
                            remediation="改用 `execFile(bin, [arg1, arg2])` 或 `spawn` 数组传参并关闭 `shell: true`。",
                        )
                    )

            # 3b. Reflected / DOM XSS (CWE-79): res.send(tainted) / innerHTML = tainted
            m_xss = JS_XSS_SINK_RE.search(raw)
            if m_xss:
                expr = next((g for g in m_xss.groups() if g is not None), "")
                origin = self._expr_taint_origin(expr, tainted)
                if origin and (idx, "CWE-79") not in seen:
                    seen.add((idx, "CWE-79"))
                    findings.append(
                        CodeSecurityFinding(
                            rule_id="OG-TAINT-JS-002",
                            rule_name="Tainted Cross-Site Scripting (XSS) via Dataflow",
                            cwe_id="CWE-79",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=idx,
                            snippet=stripped[:180],
                            description=f"污点追踪发现外部输入 `{origin}` 未经转义或净化直接输出到 HTML/响应体，存在 XSS 注入风险。",
                            remediation="使用 `DOMPurify.sanitize()` / `escapeHtml()` 净化 HTML，或使用 `res.json()` 返回结构化数据。",
                        )
                    )

            # 3c. SSRF (CWE-918): fetch(tainted) / axios.get(tainted)
            m_ssrf = JS_SSRF_SINK_RE.search(raw)
            if m_ssrf:
                ssrf_arg = m_ssrf.group(1).strip()
                # Same-origin relative path literal (`/api/...`) cannot pivot to external/internal hosts
                if not re.match(r"""^['"`]/[^/]""", ssrf_arg):
                    origin = self._expr_taint_origin(ssrf_arg, tainted)
                    if origin and (idx, "CWE-918") not in seen:
                        seen.add((idx, "CWE-918"))
                        findings.append(
                            CodeSecurityFinding(
                                rule_id="OG-TAINT-JS-003",
                                rule_name="Tainted Node.js/JS Server-Side Request Forgery (SSRF)",
                                cwe_id="CWE-918",
                                severity=Severity.HIGH,
                                file_path=file_path,
                                line_number=idx,
                                snippet=stripped[:180],
                                description=f"污点追踪发现外部输入 `{origin}` 未经域名白名单校验直接作为出站请求 URL，存在 SSRF 风险。",
                                remediation="使用 `new URL()` 严格校验协议与白名单主机名，并拦截内网/回环 IP 地址。",
                            )
                        )

            # 3d. Path Traversal (CWE-22): fs.readFile(tainted)
            m_path = JS_PATH_SINK_RE.search(raw)
            if m_path and not path_guarded:
                origin = self._expr_taint_origin(m_path.group(1), tainted)
                if origin and (idx, "CWE-22") not in seen:
                    seen.add((idx, "CWE-22"))
                    findings.append(
                        CodeSecurityFinding(
                            rule_id="OG-TAINT-JS-004",
                            rule_name="Tainted Node.js Path Traversal (fs File Access)",
                            cwe_id="CWE-22",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=idx,
                            snippet=stripped[:180],
                            description=f"污点追踪发现外部输入 `{origin}` 未经路径边界检查流入 `fs` 文件操作，存在目录穿越风险。",
                            remediation="使用 `path.basename()` 剥离路径并在 `path.resolve()` 后校验 `resolved.startsWith(safeRoot)`。",
                        )
                    )

            # 3e. Prototype Pollution (CWE-1321): target[taintedKey] = ...
            m_proto = JS_PROTO_POLLUTE_RE.search(raw)
            if m_proto and not proto_guarded:
                key_var = m_proto.group(2)
                if key_var in tainted and (idx, "CWE-1321") not in seen:
                    seen.add((idx, "CWE-1321"))
                    findings.append(
                        CodeSecurityFinding(
                            rule_id="OG-TAINT-JS-005",
                            rule_name="Tainted Prototype Pollution via Dynamic Property Key",
                            cwe_id="CWE-1321",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=idx,
                            snippet=stripped[:180],
                            description=f"动态属性写入键 `{key_var}` 来自外部输入 `{tainted[key_var]}` 且缺少 `__proto__`/`constructor`/`prototype` 过滤，存在原型链污染风险。",
                            remediation="改用 `Map` / `Object.create(null)`，或在写入前显式拒绝 `__proto__`、`constructor`、`prototype`。",
                        )
                    )

            # 3f. Dynamic Code Execution (CWE-94): eval(tainted) / new Function(tainted) / vm.runInNewContext
            m_eval = JS_EVAL_SINK_RE.search(raw)
            if m_eval:
                expr = next((g for g in m_eval.groups() if g is not None), "")
                origin = self._expr_taint_origin(expr, tainted)
                if origin and (idx, "CWE-94") not in seen:
                    seen.add((idx, "CWE-94"))
                    findings.append(
                        CodeSecurityFinding(
                            rule_id="OG-TAINT-JS-006",
                            rule_name="Tainted Dynamic Code Execution (eval / Function / vm)",
                            cwe_id="CWE-94",
                            severity=Severity.CRITICAL,
                            file_path=file_path,
                            line_number=idx,
                            snippet=stripped[:180],
                            description=f"污点追踪发现外部输入 `{origin}` 流入动态代码执行入口（`eval` / `new Function` / `vm.runIn*Context`），存在远程代码执行 (RCE) 风险。",
                            remediation="严禁将外部输入传入 `eval`、`new Function` 或非隔离 `vm` 上下文，请改用 `JSON.parse()` 或受控白名单映射。",
                        )
                    )

        return findings

    @staticmethod
    def _expr_taint_origin(expr: str, tainted: Dict[str, str]) -> Optional[str]:
        if not expr or JS_SANITIZER_RE.search(expr):
            return None
        m_src = JS_TAINT_SOURCE_RE.search(expr)
        if m_src:
            return m_src.group(0)
        for var_name, origin in tainted.items():
            if re.search(rf"\b{re.escape(var_name)}\b", expr):
                return origin
        return None
