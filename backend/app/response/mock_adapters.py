"""
Mock Response Adapters for Autonomous Threat Detection.
Enterprise containment and remediation simulation (Zero Destructive Impact).
Simulates EDR, Firewall, IAM, and Endpoint forensic response systems.
"""

from datetime import datetime, timezone
import uuid
from typing import Dict, Any, List, Optional
from app.schemas.response import ActionExecutionReceipt


class MockEDRAdapter:
    """Simulates CrowdStrike Falcon / SentinelOne EDR API."""

    def __init__(self):
        self.isolated_hosts: Dict[str, Dict[str, Any]] = {}
        self.terminated_processes: List[Dict[str, Any]] = []
        self.quarantined_files: Dict[str, Dict[str, Any]] = {}

    def isolate_endpoint(self, host: str, action_id: str, operator: str, reason: str = "") -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.isolated_hosts[host] = {
            "isolated_at": now,
            "action_id": action_id,
            "operator": operator,
            "reason": reason or "Autonomous / Analyst Containment",
        }
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockEDRAdapter",
            target=host,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=62.0,
            output_summary=f"Endpoint '{host}' successfully isolated via EDR API (Restricted Network Mode).",
            rollback_supported=True,
            verification_check={
                "network_state": "RESTRICTED_REMEDIATION_ONLY",
                "agent_status": "AGENT_ACTIVE_ISOLATED",
                "operator": operator,
            },
        )

    def reconnect_endpoint(self, host: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.isolated_hosts.pop(host, None)
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockEDRAdapter",
            target=host,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=48.0,
            output_summary=f"Endpoint '{host}' connectivity fully restored.",
            rollback_supported=True,
            verification_check={
                "network_state": "FULL_CONNECTIVITY_RESTORED",
                "operator": operator,
            },
        )

    def terminate_process(self, process_identifier: str, host: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        record = {
            "process": process_identifier,
            "host": host,
            "terminated_at": now,
            "action_id": action_id,
            "operator": operator,
        }
        self.terminated_processes.append(record)
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockEDRAdapter",
            target=f"{host}:{process_identifier}",
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=35.0,
            output_summary=f"Process '{process_identifier}' on '{host}' forcefully terminated via SIGKILL.",
            rollback_supported=False,
            verification_check={
                "process": process_identifier,
                "host": host,
                "exit_code": -9,
                "operator": operator,
            },
        )

    def quarantine_file(self, file_path_or_hash: str, host: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        vault_loc = f"/var/quarantine/{uuid.uuid4().hex[:12]}.bin"
        self.quarantined_files[file_path_or_hash] = {
            "host": host,
            "quarantined_at": now,
            "action_id": action_id,
            "vault_path": vault_loc,
        }
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockEDRAdapter",
            target=file_path_or_hash,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=88.0,
            output_summary=f"File '{file_path_or_hash}' moved to secure encrypted quarantine vault.",
            rollback_supported=True,
            verification_check={
                "vault_location": vault_loc,
                "file_attributes": "RESTRICTED_READ_ONLY",
                "operator": operator,
            },
        )


class MockFirewallAdapter:
    """Simulates Palo Alto Networks / Cisco Fortinet Firewall API."""

    def __init__(self):
        self.blocked_ips: Dict[str, Dict[str, Any]] = {}
        self.blocked_domains: Dict[str, Dict[str, Any]] = {}

    def block_ip(self, ip: str, action_id: str, operator: str, direction: str = "IN_OUT") -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        rule_name = f"AUTOSECRULE_DROP_{ip.replace('.', '_')}"
        self.blocked_ips[ip] = {
            "blocked_at": now,
            "action_id": action_id,
            "rule_name": rule_name,
            "direction": direction,
            "operator": operator,
        }
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockFirewallAdapter",
            target=ip,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=110.0,
            output_summary=f"IP '{ip}' blocked at perimeter firewall rule '{rule_name}'.",
            rollback_supported=True,
            verification_check={
                "rule_name": rule_name,
                "policy_group": "ZERO_TRUST_DYNAMIC_BLOCKLIST",
                "direction": direction,
                "operator": operator,
            },
        )

    def unblock_ip(self, ip: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.blocked_ips.pop(ip, None)
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockFirewallAdapter",
            target=ip,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=95.0,
            output_summary=f"Firewall block rule for IP '{ip}' removed successfully.",
            rollback_supported=True,
            verification_check={
                "status": "RULE_REMOVED",
                "operator": operator,
            },
        )

    def block_domain(self, domain: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.blocked_domains[domain] = {
            "blocked_at": now,
            "action_id": action_id,
            "sinkhole_ip": "0.0.0.0",
            "operator": operator,
        }
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockFirewallAdapter",
            target=domain,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=75.0,
            output_summary=f"Domain '{domain}' sinkholed to 0.0.0.0 on authoritative DNS resolvers.",
            rollback_supported=True,
            verification_check={
                "dns_response": "NXDOMAIN_OR_SINKHOLE",
                "sinkhole_ip": "0.0.0.0",
                "operator": operator,
            },
        )

    def unblock_domain(self, domain: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.blocked_domains.pop(domain, None)
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockFirewallAdapter",
            target=domain,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=70.0,
            output_summary=f"Domain '{domain}' sinkhole removed and restored in DNS cache.",
            rollback_supported=True,
            verification_check={
                "status": "DNS_RECORD_RESTORED",
                "operator": operator,
            },
        )


class MockIAMAdapter:
    """Simulates Microsoft Entra ID / Okta IAM API."""

    def __init__(self):
        self.disabled_users: Dict[str, Dict[str, Any]] = {}
        self.revoked_tokens: List[Dict[str, Any]] = []

    def disable_user(self, username: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.disabled_users[username] = {
            "disabled_at": now,
            "action_id": action_id,
            "account_enabled": False,
            "operator": operator,
        }
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockIAMAdapter",
            target=username,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=130.0,
            output_summary=f"User account '{username}' disabled and all active sessions revoked.",
            rollback_supported=True,
            verification_check={
                "account_enabled": False,
                "active_sessions_revoked": True,
                "operator": operator,
            },
        )

    def enable_user(self, username: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.disabled_users.pop(username, None)
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockIAMAdapter",
            target=username,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=120.0,
            output_summary=f"User account '{username}' re-enabled in IAM directory.",
            rollback_supported=True,
            verification_check={
                "account_enabled": True,
                "operator": operator,
            },
        )

    def reset_sessions(self, username: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        self.revoked_tokens.append({"user": username, "revoked_at": now, "action_id": action_id})
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockIAMAdapter",
            target=username,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=90.0,
            output_summary=f"Refresh tokens and active sessions invalidated for user '{username}'.",
            rollback_supported=False,
            verification_check={
                "refresh_tokens_invalidated": True,
                "operator": operator,
            },
        )


class MockEndpointAdapter:
    """Simulates Forensic Artifact Gathering & Live Forensics."""

    def __init__(self):
        self.forensic_bundles: Dict[str, Dict[str, Any]] = {}

    def collect_forensics(self, host: str, action_id: str, operator: str) -> ActionExecutionReceipt:
        now = datetime.now(timezone.utc).isoformat()
        bundle_id = f"FORENSIC_PKG_{uuid.uuid4().hex[:8].upper()}"
        self.forensic_bundles[bundle_id] = {
            "host": host,
            "collected_at": now,
            "action_id": action_id,
            "artifacts": ["memory_triage.dmp", "mft_dump.csv", "shimcache.json", "evtx_security.zip"],
        }
        return ActionExecutionReceipt(
            action_id=action_id,
            adapter_name="MockEndpointAdapter",
            target=host,
            status="SUCCESS",
            execution_timestamp=now,
            latency_ms=210.0,
            output_summary=f"Forensic triage package '{bundle_id}' collected from '{host}' (4 artifacts).",
            rollback_supported=False,
            verification_check={
                "bundle_id": bundle_id,
                "artifacts_packaged": 4,
                "vault_uri": f"s3://soc-evidence-vault/{bundle_id}",
                "operator": operator,
            },
        )


class MockAdapterRegistry:
    """
    Unified mock adapter gateway orchestrating all response capabilities.
    Maintains centralized state for auditability and operator inspection.
    """

    def __init__(self):
        self.edr = MockEDRAdapter()
        self.firewall = MockFirewallAdapter()
        self.iam = MockIAMAdapter()
        self.endpoint = MockEndpointAdapter()

    def reset_state(self):
        """Clears all mock containment states for clean testing."""
        self.edr = MockEDRAdapter()
        self.firewall = MockFirewallAdapter()
        self.iam = MockIAMAdapter()
        self.endpoint = MockEndpointAdapter()

    def get_live_state(self) -> Dict[str, Any]:
        """Returns consolidated snapshot of active containment across all mock layers."""
        return {
            "isolated_endpoints": list(self.edr.isolated_hosts.keys()),
            "isolated_endpoints_details": self.edr.isolated_hosts,
            "blocked_ips": list(self.firewall.blocked_ips.keys()),
            "blocked_ips_details": self.firewall.blocked_ips,
            "blocked_domains": list(self.firewall.blocked_domains.keys()),
            "blocked_domains_details": self.firewall.blocked_domains,
            "disabled_users": list(self.iam.disabled_users.keys()),
            "disabled_users_details": self.iam.disabled_users,
            "terminated_processes_count": len(self.edr.terminated_processes),
            "quarantined_files_count": len(self.edr.quarantined_files),
            "forensic_bundles_count": len(self.endpoint.forensic_bundles),
        }

    def execute_action(
        self,
        action_type: str,
        target: str,
        parameters: Optional[Dict[str, Any]],
        action_id: str,
        operator: str,
    ) -> ActionExecutionReceipt:
        """Dispatches action execution to appropriate simulated adapter."""
        act = action_type.strip().upper()
        params = parameters or {}

        if act == "ISOLATE_ENDPOINT":
            reason = params.get("reason", "Autonomous / Analyst Containment")
            return self.edr.isolate_endpoint(target, action_id, operator, reason)

        elif act == "RECONNECT_ENDPOINT":
            return self.edr.reconnect_endpoint(target, action_id, operator)

        elif act == "TERMINATE_PROCESS":
            host = params.get("host", "unknown_host")
            return self.edr.terminate_process(target, host, action_id, operator)

        elif act == "QUARANTINE_FILE":
            host = params.get("host", "unknown_host")
            return self.edr.quarantine_file(target, host, action_id, operator)

        elif act == "BLOCK_IP":
            direction = params.get("direction", "IN_OUT")
            return self.firewall.block_ip(target, action_id, operator, direction)

        elif act == "UNBLOCK_IP":
            return self.firewall.unblock_ip(target, action_id, operator)

        elif act == "BLOCK_DOMAIN":
            return self.firewall.block_domain(target, action_id, operator)

        elif act == "UNBLOCK_DOMAIN":
            return self.firewall.unblock_domain(target, action_id, operator)

        elif act == "DISABLE_USER":
            return self.iam.disable_user(target, action_id, operator)

        elif act == "ENABLE_USER":
            return self.iam.enable_user(target, action_id, operator)

        elif act == "RESET_SESSIONS":
            return self.iam.reset_sessions(target, action_id, operator)

        elif act == "COLLECT_FORENSICS":
            return self.endpoint.collect_forensics(target, action_id, operator)

        else:
            raise ValueError(f"Unsupported action_type for mock execution: {action_type}")

    def rollback_action(
        self,
        action_type: str,
        target: str,
        parameters: Optional[Dict[str, Any]],
        action_id: str,
        operator: str,
    ) -> ActionExecutionReceipt:
        """Dispatches compensating rollback action."""
        act = action_type.strip().upper()

        if act == "ISOLATE_ENDPOINT":
            return self.edr.reconnect_endpoint(target, action_id, operator)

        elif act == "BLOCK_IP":
            return self.firewall.unblock_ip(target, action_id, operator)

        elif act == "BLOCK_DOMAIN":
            return self.firewall.unblock_domain(target, action_id, operator)

        elif act == "DISABLE_USER":
            return self.iam.enable_user(target, action_id, operator)

        else:
            raise ValueError(f"Action '{action_type}' does not support automatic rollback or is non-reversible.")


mock_adapters = MockAdapterRegistry()
