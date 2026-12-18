import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set, Tuple
from sqlalchemy.orm import Session
from app.models.alert import Alert
from app.models.incident import Incident
from app.correlation.graph_builder import graph_builder, EntityGraphBuilder
from app.correlation.timeline_builder import timeline_builder, TACTIC_MAP


SEVERITY_WEIGHTS = {
    "CRITICAL": 85.0,
    "HIGH": 70.0,
    "MEDIUM": 50.0,
    "LOW": 30.0,
    "INFORMATIONAL": 15.0,
}


class AlertCorrelationEngine:
    """
    Deterministic Alert Correlation & Incident Construction Engine.
    Converts disparate security alerts into unified incidents via multi-factor
    entity overlap, temporal proximity, and MITRE kill-chain synergy.
    
    Zero-LLM guarantee: 100% deterministic, reproducible graph clustering.
    """

    def __init__(self, time_window_seconds: int = 3600, correlation_threshold: float = 0.40):
        self.time_window_seconds = time_window_seconds
        self.correlation_threshold = correlation_threshold

    @staticmethod
    def _parse_ts(dt: Any) -> datetime:
        if isinstance(dt, datetime):
            return dt
        if isinstance(dt, str):
            try:
                return datetime.fromisoformat(dt.replace("Z", "+00:00"))
            except Exception:
                pass
        return datetime.now(timezone.utc)

    def calculate_pairwise_score(self, a1: Alert, a2: Alert) -> Tuple[float, List[str]]:
        """
        Calculates correlation score between two alerts based on shared entities,
        indicators, temporal proximity, and kill-chain complementary tactics.
        """
        # Temporal proximity check
        t1 = self._parse_ts(a1.timestamp or a1.created_at)
        t2 = self._parse_ts(a2.timestamp or a2.created_at)
        time_diff = abs((t1 - t2).total_seconds())

        # If beyond 2x time window and no exact domain/hash overlap, drop score to 0
        ev1 = a1.evidence or {}
        ev2 = a2.evidence or {}
        shared_hash = False
        h1 = ev1.get("file_hash") or ev1.get("sha256")
        h2 = ev2.get("file_hash") or ev2.get("sha256")
        if h1 and h2 and h1.lower() == h2.lower():
            shared_hash = True

        shared_domain = False
        d1 = ev1.get("domain") or ev1.get("matched_domain")
        d2 = ev2.get("domain") or ev2.get("matched_domain")
        if d1 and d2 and d1.lower() == d2.lower():
            shared_domain = True

        if time_diff > (self.time_window_seconds * 2) and not (shared_hash or shared_domain):
            return 0.0, []

        # Temporal decay factor: 1.0 within window, degrades gracefully between 1x and 2x window
        if time_diff <= self.time_window_seconds:
            t_factor = 1.0
        else:
            decay = (time_diff - self.time_window_seconds) / float(self.time_window_seconds)
            t_factor = max(0.2, 1.0 - (decay * 0.8))

        e1 = a1.entities or {}
        e2 = a2.entities or {}

        score = 0.0
        factors = []

        # 1. Host Overlap
        hosts1 = set(e1.get("hosts", []))
        hosts2 = set(e2.get("hosts", []))
        shared_hosts = hosts1.intersection(hosts2)
        if shared_hosts:
            score += 0.35
            factors.append(f"shared_host:{','.join(shared_hosts)}")

        # 2. User Overlap
        users1 = set(e1.get("users", []))
        users2 = set(e2.get("users", []))
        shared_users = users1.intersection(users2)
        if shared_users:
            score += 0.35
            factors.append(f"shared_user:{','.join(shared_users)}")

        # 3. IP Overlap
        ips1 = set(e1.get("ips", []))
        ips2 = set(e2.get("ips", []))
        shared_ips = ips1.intersection(ips2)
        for ip in shared_ips:
            if not EntityGraphBuilder.is_private_ip(ip):
                score += 0.40
                factors.append(f"shared_external_ip:{ip}")
            else:
                score += 0.20
                factors.append(f"shared_internal_ip:{ip}")

        # 4. Hash / Domain Overlap
        if shared_hash:
            score += 0.40
            factors.append(f"shared_file_hash:{h1}")
        if shared_domain:
            score += 0.40
            factors.append(f"shared_domain:{d1}")

        # 5. Process Overlap
        procs1 = set(e1.get("processes", []))
        procs2 = set(e2.get("processes", []))
        shared_procs = procs1.intersection(procs2)
        if shared_procs:
            score += 0.20
            factors.append(f"shared_process:{','.join(shared_procs)}")

        # 6. Kill-Chain Progression (Complementary Tactics)
        r1 = a1.detection_rule or a1.source_rule or ""
        r2 = a2.detection_rule or a2.source_rule or ""
        stage1, _ = TACTIC_MAP.get(r1, ("Execution", "T1059"))
        stage2, _ = TACTIC_MAP.get(r2, ("Execution", "T1059"))
        if stage1 != stage2 and (shared_hosts or shared_users or shared_ips):
            score += 0.15
            factors.append(f"kill_chain_synergy:{stage1}->{stage2}")

        final_score = min(1.0, score * t_factor)
        return final_score, factors

    def cluster_alerts(self, alerts: List[Alert]) -> List[List[Alert]]:
        """
        Performs connected-component graph clustering over pairwise alert correlation scores.
        Unrelated alerts with no shared entities or separated across time windows remain separate.
        """
        n = len(alerts)
        if n == 0:
            return []
        if n == 1:
            return [[alerts[0]]]

        # Build adjacency graph
        adj: Dict[int, Set[int]] = {i: set() for i in range(n)}
        for i in range(n):
            for j in range(i + 1, n):
                score, _ = self.calculate_pairwise_score(alerts[i], alerts[j])
                if score >= self.correlation_threshold:
                    adj[i].add(j)
                    adj[j].add(i)

        # Connected components via BFS/DFS
        visited: Set[int] = set()
        clusters: List[List[Alert]] = []

        for i in range(n):
            if i not in visited:
                cluster = []
                queue = [i]
                visited.add(i)
                while queue:
                    curr = queue.pop(0)
                    cluster.append(alerts[curr])
                    for neighbor in adj[curr]:
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append(neighbor)
                clusters.append(cluster)

        return clusters

    def derive_priority(self, risk_score: float) -> str:
        if risk_score >= 80.0:
            return "P1"
        elif risk_score >= 60.0:
            return "P2"
        elif risk_score >= 40.0:
            return "P3"
        return "P4"

    def synthesize_incident(self, incident_id: str, alerts: List[Alert]) -> Dict[str, Any]:
        """
        Deterministically synthesizes an Incident dictionary from a cluster of correlated alerts.
        """
        # Determine highest severity
        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
        alert_sevs = [a.severity for a in alerts]
        highest_sev = "MEDIUM"
        for s in severity_order:
            if s in alert_sevs:
                highest_sev = s
                break

        # Aggregate Entities
        affected_hosts = set()
        affected_users = set()
        all_ips = set()
        all_procs = set()
        indicators = []
        techniques = set()
        all_factors = set()

        for a in alerts:
            ents = a.entities or {}
            for h in ents.get("hosts", []):
                if h:
                    affected_hosts.add(h)
            for u in ents.get("users", []):
                if u:
                    affected_users.add(u)
            for ip in ents.get("ips", []):
                if ip:
                    all_ips.add(ip)
            for p in ents.get("processes", []):
                if p:
                    all_procs.add(p)

            # Indicators from Evidence
            ev = a.evidence or {}
            if ev.get("matched_ip"):
                indicators.append({"type": "ip", "value": ev["matched_ip"], "context": "c2_ip"})
            if ev.get("domain"):
                indicators.append({"type": "domain", "value": ev["domain"], "context": "c2_domain"})
            if ev.get("file_hash") or ev.get("sha256"):
                h_val = ev.get("file_hash") or ev.get("sha256")
                indicators.append({"type": "file_hash", "value": h_val, "context": "malware_payload"})

            # MITRE Technique
            rule = a.detection_rule or a.source_rule or ""
            _, tech = TACTIC_MAP.get(rule, ("Execution", "T1059"))
            if tech:
                techniques.add(tech)

        # Deduplicate indicators by type+value
        unique_indicators = []
        seen_ind = set()
        for ind in indicators:
            key = f"{ind['type']}:{ind['value']}"
            if key not in seen_ind:
                seen_ind.add(key)
                unique_indicators.append(ind)

        # Calculate Risk Score
        base_risk = SEVERITY_WEIGHTS.get(highest_sev, 50.0)
        count_boost = min(15.0, (len(alerts) - 1) * 4.0)
        technique_boost = min(15.0, len(techniques) * 3.0)
        risk_score = round(min(100.0, base_risk + count_boost + technique_boost), 1)

        # Calculate Confidence Score
        avg_conf = sum(a.confidence for a in alerts) / len(alerts)
        entity_boost = 5.0 if (len(affected_hosts) > 0 and len(affected_users) > 0) else 0.0
        confidence_score = round(min(100.0, avg_conf + entity_boost), 1)

        priority = self.derive_priority(risk_score)

        # Title generation
        host_str = list(affected_hosts)[0] if affected_hosts else "Enterprise Asset"
        user_str = list(affected_users)[0] if affected_users else "Active Identity"
        if len(alerts) > 1:
            title = f"Correlated Multi-Alert Incident on {host_str} ({user_str})"
        else:
            title = f"Security Incident: {alerts[0].title} on {host_str}"

        # Investigation summary
        rules_triggered = [a.detection_rule for a in alerts if a.detection_rule]
        summary = (
            f"Automated correlation engine linked {len(alerts)} security alert(s) across "
            f"user(s) [{', '.join(affected_users) or 'None'}] and host(s) [{', '.join(affected_hosts) or 'None'}]. "
            f"Identified MITRE techniques: {', '.join(sorted(techniques))}. "
            f"Triggered detection rules: {', '.join(rules_triggered)}."
        )

        # Recommended Actions
        recommended_actions = []
        for h in affected_hosts:
            recommended_actions.append({
                "action": "ISOLATE_HOST",
                "target": h,
                "requires_approval": True,
                "impact": f"Isolate endpoint {h} from network traffic to prevent lateral movement",
            })
        for u in affected_users:
            recommended_actions.append({
                "action": "REVOKE_SESSIONS",
                "target": u,
                "requires_approval": True,
                "impact": f"Revoke active authentication tokens and reset credentials for {u}",
            })
        for ip in all_ips:
            if not EntityGraphBuilder.is_private_ip(ip):
                recommended_actions.append({
                    "action": "BLOCK_IP",
                    "target": ip,
                    "requires_approval": False,
                    "impact": f"Block egress/ingress traffic to external adversary IP {ip} at perimeter firewall",
                })
        for p in all_procs:
            if any(mal in p.lower() for mal in ["mimikatz", "procdump", "powershell", "vssadmin", "certutil"]):
                recommended_actions.append({
                    "action": "KILL_PROCESS",
                    "target": p,
                    "requires_approval": False,
                    "impact": f"Terminate malicious running process {p} across endpoints",
                })

        # Build Graph and Timeline
        attack_graph = graph_builder.build_graph(incident_id, title, alerts)
        attack_timeline = timeline_builder.build_timeline(alerts)

        # Timestamps
        timestamps = [self._parse_ts(a.timestamp or a.created_at) for a in alerts]
        first_seen = min(timestamps) if timestamps else datetime.now(timezone.utc)
        last_seen = max(timestamps) if timestamps else datetime.now(timezone.utc)

        # Legacy structures for backwards compatibility
        blast_radius = {
            "users": list(affected_users),
            "hosts": list(affected_hosts),
            "ips": list(all_ips),
            "processes": list(all_procs),
        }
        legacy_timeline = [
            {"time": item.get("time", "00:00"), "event": item.get("description", item.get("title", ""))}
            for item in attack_timeline
        ]

        return {
            "incident_id": incident_id,
            "title": title,
            "summary": summary,
            "investigation_summary": summary,
            "severity": highest_sev,
            "priority": priority,
            "status": "OPEN",
            "risk_score": risk_score,
            "confidence_score": confidence_score,
            "affected_assets": list(affected_hosts),
            "affected_users": list(affected_users),
            "indicators": unique_indicators,
            "techniques": sorted(list(techniques)),
            "evidence": {
                "matched_alert_ids": [a.alert_id or str(a.id) for a in alerts],
                "alert_count": len(alerts),
                "severity_distribution": {s: alert_sevs.count(s) for s in set(alert_sevs)},
            },
            "attack_timeline": attack_timeline,
            "attack_graph": attack_graph,
            "recommended_actions": recommended_actions,
            "analyst_notes": [],
            "analyst_verdict": "UNDECIDED",
            "first_seen": first_seen,
            "last_seen": last_seen,
            "mitre_tactics": sorted(list(techniques)),
            "blast_radius": blast_radius,
            "timeline": legacy_timeline,
        }

    def correlate_alerts(self, db: Session, alerts: List[Alert]) -> List[Incident]:
        """
        Executes full correlation, clusters alerts into coherent incidents,
        and saves or updates incidents in the database with zero LLM calls.
        """
        clusters = self.cluster_alerts(alerts)
        persisted_incidents = []

        for cluster in clusters:
            # Check if any alert in the cluster is already linked to an existing incident
            existing_incident = None
            for a in cluster:
                if a.incident_id:
                    existing_incident = db.query(Incident).filter(Incident.id == a.incident_id).first()
                    if existing_incident:
                        break

            if existing_incident:
                # Merge alerts into existing incident
                all_cluster_alerts = list(existing_incident.alerts)
                for a in cluster:
                    if a not in all_cluster_alerts:
                        all_cluster_alerts.append(a)
                        a.incident_id = existing_incident.id
                
                # Resynthesize incident dossier
                inc_data = self.synthesize_incident(existing_incident.incident_id, all_cluster_alerts)
                for k, v in inc_data.items():
                    if hasattr(existing_incident, k) and k not in ["id", "incident_id", "created_at"]:
                        setattr(existing_incident, k, v)
                
                db.commit()
                db.refresh(existing_incident)
                persisted_incidents.append(existing_incident)
            else:
                # Create a new incident
                new_inc_id = f"INC-{uuid.uuid4().hex[:12].upper()}"
                inc_data = self.synthesize_incident(new_inc_id, cluster)
                incident_obj = Incident(**inc_data)
                db.add(incident_obj)
                db.commit()
                db.refresh(incident_obj)

                # Link alerts to this incident
                for a in cluster:
                    a.incident_id = incident_obj.id
                db.commit()
                db.refresh(incident_obj)
                persisted_incidents.append(incident_obj)

        return persisted_incidents


correlation_engine = AlertCorrelationEngine()
