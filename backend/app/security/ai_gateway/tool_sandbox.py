"""
Tool Execution Sandbox and Enforcement Layer for AI Security Gateway.
Enforces non-negotiable security invariants:
1. Hard prohibition of arbitrary shell commands (no subprocess, bash, powershell, os.system).
2. Hard prohibition of raw/arbitrary SQL execution (no raw SQL queries accepted from agents).
3. Tool allowlist enforcement (agents cannot call arbitrary or unapproved tools).
4. Strict RBAC permission checks before dispatching any tool.
5. Parameter type safety and schema validation.
6. Policy engine integration preventing direct execution of destructive actions.
"""

import re
from typing import Dict, Any, Callable, Optional, List, Set
from app.core.logging import get_logger
from app.core.security import RoleEnum

logger = get_logger(__name__)


# Forbidden keywords in tool names or parameters that indicate shell/code or SQL attacks
FORBIDDEN_SHELL_PATTERNS = [
    r"(?i)(exec|eval|system|popen|subprocess|os\.system|__import__)",
    r"(?i)(powershell|pwsh|cmd\.exe|bash|sh|zsh)",
    r"(?i)(rm\s+-rf|del\s+/f|mkfs|format\s+[a-z]:)",
    r"(?i)(curl\s+.*\|\s*sh|wget\s+.*\|\s*bash)",
]

FORBIDDEN_SQL_PATTERNS = [
    r"(?i)(union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|drop\s+table|drop\s+database)",
    r"(?i)(alter\s+table|truncate\s+table|information_schema|xp_cmdshell)",
    r"--\s*$",
]


class ToolSecurityViolation(Exception):
    """Raised when an agent attempts an unauthorized, shell, SQL, or destructive tool action."""
    pass


class ToolPermission:
    def __init__(
        self,
        name: str,
        handler: Callable,
        allowed_roles: List[RoleEnum],
        description: str,
        is_read_only: bool = True,
        is_destructive: bool = False,
    ):
        self.name = name
        self.handler = handler
        self.allowed_roles = allowed_roles
        self.description = description
        self.is_read_only = is_read_only
        self.is_destructive = is_destructive


class ToolSandbox:
    """
    Secure isolated execution gateway for agent tools.
    """

    def __init__(self):
        self._registered_tools: Dict[str, ToolPermission] = {}
        self._execution_audit_log: List[Dict[str, Any]] = []

    def register_tool(
        self,
        name: str,
        handler: Callable,
        allowed_roles: Optional[List[RoleEnum]] = None,
        description: str = "",
        is_read_only: bool = True,
        is_destructive: bool = False,
    ):
        """Registers a permitted tool with specific RBAC controls."""
        roles = allowed_roles or [RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN]
        self._registered_tools[name] = ToolPermission(
            name=name,
            handler=handler,
            allowed_roles=roles,
            description=description,
            is_read_only=is_read_only,
            is_destructive=is_destructive,
        )

    def get_registered_tool_names(self) -> List[str]:
        return list(self._registered_tools.keys())

    def _inspect_parameters_for_forbidden_payloads(self, params: Dict[str, Any]):
        """
        Recursively verifies that no parameters contain shell injection or arbitrary SQL strings.
        """
        param_str = str(params)

        for pat in FORBIDDEN_SHELL_PATTERNS:
            if re.search(pat, param_str):
                raise ToolSecurityViolation(
                    f"CRITICAL_SAFETY_VIOLATION: Shell execution pattern detected in parameters: '{pat}'. "
                    "Agents are strictly forbidden from executing arbitrary shell commands."
                )

        for pat in FORBIDDEN_SQL_PATTERNS:
            if re.search(pat, param_str):
                raise ToolSecurityViolation(
                    f"CRITICAL_SAFETY_VIOLATION: Raw SQL pattern detected in parameters: '{pat}'. "
                    "Agents are strictly forbidden from executing arbitrary SQL."
                )

    def execute_tool(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        caller_role: RoleEnum = RoleEnum.SOC_ANALYST,
        caller_agent: str = "agent",
    ) -> Any:
        """
        Executes a tool within the sandbox after enforcing:
        1. Tool Allowlist check
        2. Arbitrary Shell check
        3. Arbitrary SQL check
        4. RBAC authorization
        5. Destructive action block
        """
        audit_entry = {
            "tool_name": tool_name,
            "caller_agent": caller_agent,
            "caller_role": caller_role.value if hasattr(caller_role, "value") else str(caller_role),
            "status": "PENDING",
            "violation": None,
        }

        # 1. Allowlist Verification
        if tool_name not in self._registered_tools:
            audit_entry["status"] = "BLOCKED_UNAUTHORIZED_TOOL"
            audit_entry["violation"] = f"Tool '{tool_name}' is not in the approved security allowlist."
            self._execution_audit_log.append(audit_entry)
            raise ToolSecurityViolation(audit_entry["violation"])

        tool_perm = self._registered_tools[tool_name]

        # 2. Parameter Inspection (Shell and SQL Prohibition)
        try:
            self._inspect_parameters_for_forbidden_payloads(parameters)
        except ToolSecurityViolation as tsv:
            audit_entry["status"] = "BLOCKED_MALICIOUS_PARAMETERS"
            audit_entry["violation"] = str(tsv)
            self._execution_audit_log.append(audit_entry)
            raise

        # 3. RBAC Check
        if caller_role not in tool_perm.allowed_roles:
            audit_entry["status"] = "BLOCKED_RBAC"
            audit_entry["violation"] = (
                f"Role '{caller_role}' is not authorized to invoke tool '{tool_name}'. "
                f"Permitted roles: {[r.value for r in tool_perm.allowed_roles]}"
            )
            self._execution_audit_log.append(audit_entry)
            raise ToolSecurityViolation(audit_entry["violation"])

        # 4. Destructive Action Direct Execution Barrier
        if tool_perm.is_destructive:
            audit_entry["status"] = "BLOCKED_DESTRUCTIVE_ACTION"
            audit_entry["violation"] = (
                f"Tool '{tool_name}' is marked DESTRUCTIVE. Agents cannot invoke destructive actions directly. "
                "Actions must be proposed through the Policy Engine and approved by an authorized human analyst."
            )
            self._execution_audit_log.append(audit_entry)
            raise ToolSecurityViolation(audit_entry["violation"])

        # 5. Safe Execution
        try:
            result = tool_perm.handler(**parameters)
            audit_entry["status"] = "SUCCESS"
            self._execution_audit_log.append(audit_entry)
            return result
        except Exception as e:
            audit_entry["status"] = "EXECUTION_ERROR"
            audit_entry["violation"] = str(e)
            self._execution_audit_log.append(audit_entry)
            raise

    def get_audit_log(self) -> List[Dict[str, Any]]:
        return list(self._execution_audit_log)


tool_sandbox = ToolSandbox()

# Register default safe read-only tools
tool_sandbox.register_tool(
    name="query_security_events",
    handler=lambda **kwargs: {"status": "SUCCESS", "events": []},
    allowed_roles=[RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN],
    description="Retrieve raw/normalized security events matching filter",
    is_read_only=True,
    is_destructive=False,
)

tool_sandbox.register_tool(
    name="query_incident_alerts",
    handler=lambda **kwargs: {"status": "SUCCESS", "alerts": []},
    allowed_roles=[RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN],
    description="Retrieve correlated alerts for an incident",
    is_read_only=True,
    is_destructive=False,
)

tool_sandbox.register_tool(
    name="lookup_indicator_intel",
    handler=lambda **kwargs: {"status": "SUCCESS", "intel": {}},
    allowed_roles=[RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN],
    description="Query threat intelligence database for indicator",
    is_read_only=True,
    is_destructive=False,
)

tool_sandbox.register_tool(
    name="lookup_mitre_technique",
    handler=lambda **kwargs: {"status": "SUCCESS", "technique": {}},
    allowed_roles=[RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN],
    description="Query MITRE ATT&CK technique details",
    is_read_only=True,
    is_destructive=False,
)

tool_sandbox.register_tool(
    name="verify_evidence_grounding",
    handler=lambda **kwargs: {"status": "SUCCESS", "grounded": True},
    allowed_roles=[RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN],
    description="Verify evidence claims against known IDs",
    is_read_only=True,
    is_destructive=False,
)

# Register high-impact destructive response actions (Flagged as is_destructive=True to prevent unapproved direct execution)
for destructive_act in [
    "execute_isolate_endpoint",
    "execute_disable_user",
    "execute_block_ip",
    "execute_terminate_process",
]:
    tool_sandbox.register_tool(
        name=destructive_act,
        handler=lambda **kwargs: {"status": "EXECUTED", "action": destructive_act},
        allowed_roles=[RoleEnum.SOC_MANAGER, RoleEnum.ADMIN],
        description=f"Destructive response action: {destructive_act}",
        is_read_only=False,
        is_destructive=True,
    )
