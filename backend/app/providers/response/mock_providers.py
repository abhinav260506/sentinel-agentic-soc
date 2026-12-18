from typing import Dict, Any, Optional
from datetime import datetime, timezone
from app.providers.response.base import ResponseProvider, ResponseResult
from app.core.logging import get_logger

logger = get_logger(__name__)


class MockEDRProvider(ResponseProvider):
    """
    Simulates Endpoint Detection & Response (EDR) containment actions.
    """
    async def execute_action(
        self, action_name: str, target: str, parameters: Optional[Dict[str, Any]] = None
    ) -> ResponseResult:
        logger.info(f"MockEDR: executing '{action_name}' on target host/entity '{target}'")
        if action_name == "ISOLATE_HOST":
            return ResponseResult(
                success=True,
                action_name=action_name,
                target=target,
                execution_time=datetime.now(timezone.utc),
                message=f"Host {target} successfully isolated from corporate network (out-of-band management preserved).",
                details={"isolation_mode": "strict", "agent_id": f"edr-agent-{target}"},
            )
        elif action_name == "KILL_PROCESS":
            pid = parameters.get("pid", 0) if parameters else 0
            return ResponseResult(
                success=True,
                action_name=action_name,
                target=target,
                execution_time=datetime.now(timezone.utc),
                message=f"Terminated rogue process '{target}' (PID: {pid}).",
                details={"pid": pid, "status": "TERMINATED"},
            )
        return ResponseResult(
            success=True,
            action_name=action_name,
            target=target,
            execution_time=datetime.now(timezone.utc),
            message=f"Executed EDR action {action_name} on {target}",
        )


class MockFirewallProvider(ResponseProvider):
    """
    Simulates Perimeter & Next-Gen Firewall (NGFW) blocking actions.
    """
    async def execute_action(
        self, action_name: str, target: str, parameters: Optional[Dict[str, Any]] = None
    ) -> ResponseResult:
        logger.info(f"MockFirewall: executing '{action_name}' on target '{target}'")
        if action_name == "BLOCK_IP":
            return ResponseResult(
                success=True,
                action_name=action_name,
                target=target,
                execution_time=datetime.now(timezone.utc),
                message=f"IP address {target} added to ingress/egress border drop policy.",
                details={"policy_group": "SOC_AUTOMATED_BLOCKLIST", "direction": "BOTH"},
            )
        return ResponseResult(
            success=True,
            action_name=action_name,
            target=target,
            execution_time=datetime.now(timezone.utc),
            message=f"Executed Firewall action {action_name} on {target}",
        )


class MockIAMProvider(ResponseProvider):
    """
    Simulates Identity and Access Management (IAM) quarantine actions.
    """
    async def execute_action(
        self, action_name: str, target: str, parameters: Optional[Dict[str, Any]] = None
    ) -> ResponseResult:
        logger.info(f"MockIAM: executing '{action_name}' on account '{target}'")
        if action_name == "REVOKE_SESSIONS":
            return ResponseResult(
                success=True,
                action_name=action_name,
                target=target,
                execution_time=datetime.now(timezone.utc),
                message=f"All active OAuth2 and Kerberos sessions revoked for identity {target}.",
                details={"revoked_tokens_count": 3, "account_status": "LOCKED_PENDING_RESET"},
            )
        return ResponseResult(
            success=True,
            action_name=action_name,
            target=target,
            execution_time=datetime.now(timezone.utc),
            message=f"Executed IAM action {action_name} on {target}",
        )
