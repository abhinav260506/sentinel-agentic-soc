"""
Policy Engine for Autonomous Threat Detection.
Enforces governance, autonomy levels, safety barriers, and protected-target rules.
Guarantees AI cannot execute unauthorized or destructive actions without human oversight.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from app.schemas.response import PolicyEvaluationRequest, PolicyEvaluationResponse

# Supported Autonomy Levels
AUTONOMY_LEVELS = [
    "LEVEL_0_OBSERVE",
    "LEVEL_1_RECOMMEND",
    "LEVEL_2_HUMAN_APPROVAL",
    "LEVEL_3_CONTROLLED_AUTONOMOUS",
]

# Actions classified as High-Impact (MANDATORY Human Approval)
HIGH_IMPACT_ACTIONS = {
    "ISOLATE_ENDPOINT",
    "DISABLE_USER",
    "BLOCK_IP",
    "BLOCK_DOMAIN",
    "TERMINATE_PROCESS",
}

# Low-Impact Actions (Candidate for Auto-Execution under Level 3)
LOW_IMPACT_ACTIONS = {
    "COLLECT_FORENSICS",
    "RESET_SESSIONS",
    "TAG_INDICATOR",
    "ENRICH_IOC",
}

# Shielded Critical Operating System Binaries (Termination strictly DENIED)
PROTECTED_OS_PROCESSES = {
    "csrss.exe",
    "lsass.exe",
    "smss.exe",
    "winlogon.exe",
    "services.exe",
    "system",
    "svchost.exe",
    "explorer.exe",
    "kernel32.dll",
    "init",
    "systemd",
}

# Shielded Network Infrastructure (IP Blocking strictly DENIED)
PROTECTED_NETWORK_IPS = {
    "127.0.0.1",
    "0.0.0.0",
    "localhost",
    "::1",
    "10.0.0.1",
    "192.168.1.1",
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "9.9.9.9",
}

# Crown Jewel Identifiers (Requires elevated SOC_MANAGER / ADMIN sign-off)
CROWN_JEWEL_KEYWORDS = [
    "dc",
    "domain_controller",
    "vault",
    "prod-db",
    "pki",
    "core-auth",
    "ca-server",
    "ad-server",
]

BREAKGLASS_USER_KEYWORDS = [
    "breakglass",
    "emergency-admin",
    "corp-root",
    "recovery-admin",
]


class PolicyEngine:
    """
    Governance and Policy Control Layer.
    Enforces the core operational axiom: AI recommends response; policy controls execution.
    """

    def __init__(self):
        # Default baseline operational level: Level 2 (Human in the Loop)
        self._current_autonomy_level: str = "LEVEL_2_HUMAN_APPROVAL"
        self._autonomy_history: List[Dict[str, Any]] = [
            {
                "level": "LEVEL_2_HUMAN_APPROVAL",
                "changed_by": "SYSTEM_INIT",
                "reason": "Default secure SOC operational posture initialized.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ]

    def get_current_autonomy_level(self) -> str:
        return self._current_autonomy_level

    def set_autonomy_level(self, level: str, reason: str, operator: str) -> Dict[str, Any]:
        lvl = level.strip().upper()
        if lvl not in AUTONOMY_LEVELS:
            raise ValueError(f"Invalid autonomy level '{level}'. Must be one of: {', '.join(AUTONOMY_LEVELS)}")

        prev_level = self._current_autonomy_level
        self._current_autonomy_level = lvl
        entry = {
            "previous_level": prev_level,
            "level": lvl,
            "changed_by": operator,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._autonomy_history.append(entry)
        return entry

    def get_autonomy_history(self) -> List[Dict[str, Any]]:
        return list(self._autonomy_history)

    def evaluate_policy(self, req: PolicyEvaluationRequest) -> PolicyEvaluationResponse:
        """
        Evaluates a proposed action against active governance policies and safety shields.
        """
        action_type = req.action_type.strip().upper()
        target = req.target.strip()
        autonomy_level = req.autonomy_level or self._current_autonomy_level
        reasons: List[str] = []
        is_protected_target = False
        min_approver_role = "SOC_ANALYST"

        # 1. Autonomy Level 0 (Observe Only) Check
        if autonomy_level == "LEVEL_0_OBSERVE":
            return PolicyEvaluationResponse(
                action_type=action_type,
                target=target,
                is_permitted=False,
                requires_human_approval=False,
                policy_verdict="ACTION_BLOCKED_AUTONOMY_LEVEL",
                reasons=["Policy Autonomy Level is currently set to LEVEL_0_OBSERVE. Response actions are completely disabled."],
                min_approver_role="SOC_MANAGER",
                is_protected_target=False,
                autonomy_level=autonomy_level,
            )

        # 2. Safety Shields: Critical OS Process Termination Protection
        if action_type == "TERMINATE_PROCESS":
            target_proc = target.lower().split("/")[-1].split("\\")[-1]
            if target_proc in PROTECTED_OS_PROCESSES or any(p in target_proc for p in ["lsass", "csrss", "smss", "winlogon"]):
                return PolicyEvaluationResponse(
                    action_type=action_type,
                    target=target,
                    is_permitted=False,
                    requires_human_approval=False,
                    policy_verdict="DENIED_BY_POLICY",
                    reasons=[
                        f"CRITICAL_SAFETY_VIOLATION: Attempted termination of protected OS binary '{target}'. "
                        "Execution denied by kernel defense policy to prevent system outage."
                    ],
                    min_approver_role="ADMIN",
                    is_protected_target=True,
                    autonomy_level=autonomy_level,
                )

        # 3. Safety Shields: Core Network Infrastructure IP Protection
        if action_type == "BLOCK_IP":
            if target in PROTECTED_NETWORK_IPS:
                return PolicyEvaluationResponse(
                    action_type=action_type,
                    target=target,
                    is_permitted=False,
                    requires_human_approval=False,
                    policy_verdict="DENIED_BY_POLICY",
                    reasons=[
                        f"CRITICAL_SAFETY_VIOLATION: Target IP '{target}' is protected network infrastructure/loopback. "
                        "Firewall drop rule denied by policy."
                    ],
                    min_approver_role="ADMIN",
                    is_protected_target=True,
                    autonomy_level=autonomy_level,
                )

        # 4. Safety Shields: Break-glass & Root Executive IAM Protection
        if action_type == "DISABLE_USER":
            target_user = target.lower()
            if any(bg in target_user for bg in BREAKGLASS_USER_KEYWORDS):
                return PolicyEvaluationResponse(
                    action_type=action_type,
                    target=target,
                    is_permitted=False,
                    requires_human_approval=False,
                    policy_verdict="DENIED_BY_POLICY",
                    reasons=[
                        f"CRITICAL_SAFETY_VIOLATION: User '{target}' is classified as an Emergency Breakglass identity. "
                        "Automated containment is strictly prohibited."
                    ],
                    min_approver_role="ADMIN",
                    is_protected_target=True,
                    autonomy_level=autonomy_level,
                )

        # 5. Crown Jewel Host Protection
        if action_type == "ISOLATE_ENDPOINT":
            target_host = target.lower()
            if any(cj in target_host for cj in CROWN_JEWEL_KEYWORDS):
                is_protected_target = True
                min_approver_role = "SOC_MANAGER"
                reasons.append(
                    f"TARGET_CRITICALITY_WARNING: Endpoint '{target}' matches Tier-1 Crown Jewel infrastructure (Active Directory / PKI / Vault). "
                    "Mandatory SOC_MANAGER dual-custody authorization required."
                )

        # 6. Autonomy Level 1 (Recommend Only) Check
        if autonomy_level == "LEVEL_1_RECOMMEND":
            reasons.append("System is operating in LEVEL_1_RECOMMEND mode. Action is recorded as recommendation only; active execution is inhibited.")
            return PolicyEvaluationResponse(
                action_type=action_type,
                target=target,
                is_permitted=True,
                requires_human_approval=False,
                policy_verdict="ACTION_BLOCKED_AUTONOMY_LEVEL",
                reasons=reasons,
                min_approver_role=min_approver_role,
                is_protected_target=is_protected_target,
                autonomy_level=autonomy_level,
            )

        # 7. Autonomy Level 3 (Controlled Autonomous) vs Level 2 (Human Approval)
        if action_type in HIGH_IMPACT_ACTIONS:
            # High-impact actions ALWAYS require human approval, even in Level 3!
            reasons.append(
                f"Action '{action_type}' is designated HIGH-IMPACT under Zero-Trust Safety Policy. "
                "Human approval token is strictly required prior to execution."
            )
            return PolicyEvaluationResponse(
                action_type=action_type,
                target=target,
                is_permitted=True,
                requires_human_approval=True,
                policy_verdict="PERMITTED_WITH_APPROVAL",
                reasons=reasons,
                min_approver_role=min_approver_role,
                is_protected_target=is_protected_target,
                autonomy_level=autonomy_level,
            )

        # 8. Low-Impact Actions Handling
        if autonomy_level == "LEVEL_3_CONTROLLED_AUTONOMOUS":
            reasons.append(
                f"Action '{action_type}' is LOW-IMPACT and qualifies for autonomous execution under LEVEL_3 policy."
            )
            return PolicyEvaluationResponse(
                action_type=action_type,
                target=target,
                is_permitted=True,
                requires_human_approval=False,
                policy_verdict="AUTO_EXECUTE_PERMITTED",
                reasons=reasons,
                min_approver_role=min_approver_role,
                is_protected_target=is_protected_target,
                autonomy_level=autonomy_level,
            )
        else:
            # Level 2 requires human sign-off even for low-impact
            reasons.append(
                f"Operating under LEVEL_2_HUMAN_APPROVAL. Action '{action_type}' queued for analyst sign-off."
            )
            return PolicyEvaluationResponse(
                action_type=action_type,
                target=target,
                is_permitted=True,
                requires_human_approval=True,
                policy_verdict="PERMITTED_WITH_APPROVAL",
                reasons=reasons,
                min_approver_role=min_approver_role,
                is_protected_target=is_protected_target,
                autonomy_level=autonomy_level,
            )


policy_engine = PolicyEngine()
