import uuid
from typing import List, Dict, Any, Optional, Set
from app.models.alert import Alert


class EntityGraphBuilder:
    """
    Constructs a rich entity & attack graph from correlated alerts and incident context.
    Produces Nodes (User, Host, IP, Domain, Process, File, Hash, Alert, Incident)
    and Edges (LOGGED_IN_FROM, EXECUTED, CONNECTED_TO, RESOLVED_TO, DOWNLOADED,
               CREATED, TRIGGERED, RELATED_TO).
    """

    @staticmethod
    def is_private_ip(ip: str) -> bool:
        if not ip:
            return False
        return (
            ip.startswith("10.")
            or ip.startswith("192.168.")
            or ip.startswith("172.16.")
            or ip.startswith("172.17.")
            or ip.startswith("172.18.")
            or ip.startswith("172.19.")
            or ip.startswith("172.2")
            or ip.startswith("172.30.")
            or ip.startswith("172.31.")
            or ip == "127.0.0.1"
        )

    def build_graph(
        self,
        incident_id: str,
        incident_title: str,
        alerts: List[Alert],
        additional_metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []
        edge_keys: Set[str] = set()

        def add_node(node_id: str, label: str, node_type: str, properties: Optional[Dict[str, Any]] = None):
            if node_id not in nodes:
                nodes[node_id] = {
                    "id": node_id,
                    "label": label,
                    "type": node_type,
                    "properties": properties or {},
                }

        def add_edge(source: str, target: str, relationship: str, properties: Optional[Dict[str, Any]] = None):
            edge_key = f"{source}->{relationship}->{target}"
            if edge_key not in edge_keys and source in nodes and target in nodes:
                edge_keys.add(edge_key)
                edges.append({
                    "id": f"edge-{uuid.uuid4().hex[:8]}",
                    "source": source,
                    "target": target,
                    "relationship": relationship,
                    "properties": properties or {},
                })

        # 1. Incident Root Node
        inc_node_id = f"incident:{incident_id}"
        add_node(
            inc_node_id,
            label=incident_title[:40],
            node_type="Incident",
            properties={"incident_id": incident_id, "title": incident_title},
        )

        # 2. Iterate over alerts to populate entities and relationships
        for alert in alerts:
            al_id = alert.alert_id or str(alert.id)
            al_node_id = f"alert:{al_id}"
            add_node(
                al_node_id,
                label=alert.title[:35],
                node_type="Alert",
                properties={
                    "alert_id": al_id,
                    "severity": alert.severity,
                    "rule": alert.detection_rule,
                    "confidence": alert.confidence,
                },
            )

            # Link Alert to Incident
            add_edge(al_node_id, inc_node_id, "RELATED_TO", {"context": "part_of_incident"})

            entities = alert.entities or {}
            evidence = alert.evidence or {}

            # Users
            users = entities.get("users", [])
            for u in users:
                if u:
                    u_node_id = f"user:{u}"
                    add_node(u_node_id, label=u, node_type="User", properties={"username": u})
                    add_edge(u_node_id, al_node_id, "TRIGGERED", {"role": "targeted_user"})

            # Hosts
            hosts = entities.get("hosts", [])
            for h in hosts:
                if h:
                    h_node_id = f"host:{h}"
                    add_node(h_node_id, label=h, node_type="Host", properties={"hostname": h})
                    add_edge(h_node_id, al_node_id, "TRIGGERED", {"role": "affected_endpoint"})

            # IPs
            ips = entities.get("ips", [])
            for ip in ips:
                if ip:
                    ip_node_id = f"ip:{ip}"
                    is_priv = self.is_private_ip(ip)
                    add_node(
                        ip_node_id,
                        label=ip,
                        node_type="IP",
                        properties={"ip": ip, "is_internal": is_priv, "is_external": not is_priv},
                    )
                    add_edge(ip_node_id, al_node_id, "TRIGGERED", {"role": "network_vector"})

            # Processes
            processes = entities.get("processes", [])
            for p in processes:
                if p:
                    p_node_id = f"process:{p}"
                    add_node(p_node_id, label=p, node_type="Process", properties={"process_name": p})
                    add_edge(p_node_id, al_node_id, "TRIGGERED", {"role": "suspicious_process"})

            # Cross-entity relationships from evidence and entities
            # User -> Host: LOGGED_IN_FROM
            for u in users:
                u_node_id = f"user:{u}"
                for h in hosts:
                    h_node_id = f"host:{h}"
                    add_edge(u_node_id, h_node_id, "LOGGED_IN_FROM", {"action": "authentication"})

                # User -> IP: LOGGED_IN_FROM
                for ip in ips:
                    ip_node_id = f"ip:{ip}"
                    add_edge(u_node_id, ip_node_id, "LOGGED_IN_FROM", {"action": "session_source"})

                # User -> Process: EXECUTED
                for p in processes:
                    p_node_id = f"process:{p}"
                    add_edge(u_node_id, p_node_id, "EXECUTED", {"actor": u})

            # Host -> Process: EXECUTED
            for h in hosts:
                h_node_id = f"host:{h}"
                for p in processes:
                    p_node_id = f"process:{p}"
                    add_edge(h_node_id, p_node_id, "EXECUTED", {"host": h})

                # Host -> IP: CONNECTED_TO
                for ip in ips:
                    ip_node_id = f"ip:{ip}"
                    add_edge(h_node_id, ip_node_id, "CONNECTED_TO", {"protocol": "TCP"})

            # Process -> IP: CONNECTED_TO
            for p in processes:
                p_node_id = f"process:{p}"
                for ip in ips:
                    ip_node_id = f"ip:{ip}"
                    add_edge(p_node_id, ip_node_id, "CONNECTED_TO", {"process": p})

            # Indicators from Evidence (Domains, Hashes, Files)
            # Domain: RESOLVED_TO or CONNECTED_TO
            domain = evidence.get("domain") or evidence.get("matched_domain") or evidence.get("query")
            if domain:
                dom_node_id = f"domain:{domain}"
                add_node(dom_node_id, label=domain, node_type="Domain", properties={"domain": domain})
                add_edge(dom_node_id, al_node_id, "TRIGGERED", {"role": "c2_domain"})
                for ip in ips:
                    ip_node_id = f"ip:{ip}"
                    add_edge(dom_node_id, ip_node_id, "RESOLVED_TO", {"domain": domain, "ip": ip})
                for h in hosts:
                    h_node_id = f"host:{h}"
                    add_edge(h_node_id, dom_node_id, "CONNECTED_TO", {"dns_query": domain})

            # Hash: CREATED or DOWNLOADED
            file_hash = evidence.get("file_hash") or evidence.get("matched_hash") or evidence.get("sha256")
            if file_hash:
                hash_node_id = f"hash:{file_hash}"
                add_node(
                    hash_node_id,
                    label=f"{file_hash[:8]}...",
                    node_type="Hash",
                    properties={"hash": file_hash, "algorithm": "SHA256"},
                )
                add_edge(hash_node_id, al_node_id, "TRIGGERED", {"role": "malware_hash"})

            # File Path
            file_path = evidence.get("file_path") or evidence.get("target_path")
            if file_path:
                file_node_id = f"file:{file_path}"
                add_node(file_node_id, label=file_path.split("\\")[-1].split("/")[-1], node_type="File", properties={"file_path": file_path})
                add_edge(file_node_id, al_node_id, "TRIGGERED", {"role": "forensic_file"})
                for p in processes:
                    p_node_id = f"process:{p}"
                    add_edge(p_node_id, file_node_id, "CREATED", {"created_by": p})

        return {
            "nodes": list(nodes.values()),
            "edges": edges,
        }


graph_builder = EntityGraphBuilder()
