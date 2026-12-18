from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from app.schemas.response import (
    RiskEvaluationRequest,
    RiskEvaluationResponse,
    ContributingFactorItem,
)

# Standard Weights (Sum = 1.00)
FACTOR_WEIGHTS = {
    "attack_stage": 0.22,
    "asset_criticality": 0.20,
    "user_privilege": 0.16,
    "detection_confidence": 0.15,
    "threat_intel_confidence": 0.12,
    "behavioral_score": 0.10,
    "correlated_alerts": 0.05,
}

# Attack Stage Severity Multipliers (0.0 to 1.0)
ATTACK_STAGE_SCORES: Dict[str, float] = {
    "impact": 1.00,
    "exfiltration": 1.00,
    "command and control": 0.85,
    "c2": 0.85,
    "lateral movement": 0.80,
    "credential access": 0.75,
    "privilege escalation": 0.65,
    "defense evasion": 0.60,
    "persistence": 0.50,
    "execution": 0.50,
    "initial access": 0.40,
    "discovery": 0.30,
    "reconnaissance": 0.20,
}

# Known Critical Assets & Identities
CROWN_JEWEL_KEYWORDS = ["dc", "domain_controller", "vault", "prod-db", "pki", "core-auth", "ca-server"]
ADMIN_USER_KEYWORDS = ["admin", "root", "ciso", "domainadmin", "globaladmin", "executive"]


class RiskEngine:
    """
    Deterministic Cybersecurity Risk Engine.
    Calculates quantitative risk score using strictly defined mathematical formulas.
    Guarantees that LLMs cannot arbitrarily inflate or deflate final risk scores.
    """

    @classmethod
    def evaluate_asset_criticality(cls, assets: List[str]) -> float:
        if not assets:
            return 0.35
        max_score = 0.35
        for asset in assets:
            a_lower = asset.lower()
            if any(k in a_lower for k in CROWN_JEWEL_KEYWORDS):
                return 1.00
            elif "prod" in a_lower or "database" in a_lower or "sql" in a_lower:
                max_score = max(max_score, 0.85)
            elif "staging" in a_lower or "app" in a_lower or "srv" in a_lower:
                max_score = max(max_score, 0.60)
            elif "wkstn" in a_lower or "pc" in a_lower or "laptop" in a_lower:
                max_score = max(max_score, 0.35)
        return max_score

    @classmethod
    def evaluate_user_privilege(cls, users: List[str]) -> float:
        if not users:
            return 0.35
        max_score = 0.35
        for user in users:
            u_lower = user.lower()
            if any(k in u_lower for k in ADMIN_USER_KEYWORDS):
                return 1.00
            elif "svc" in u_lower or "service" in u_lower or "backup" in u_lower:
                max_score = max(max_score, 0.70)
            elif "analyst" in u_lower or "dev" in u_lower or "engineer" in u_lower:
                max_score = max(max_score, 0.55)
            else:
                max_score = max(max_score, 0.35)
        return max_score

    @classmethod
    def evaluate_attack_stage(cls, stage: Optional[str]) -> float:
        if not stage:
            return 0.40
        stage_clean = stage.strip().lower()
        for k, v in ATTACK_STAGE_SCORES.items():
            if k in stage_clean:
                return v
        return 0.40

    @classmethod
    def calculate_risk(cls, req: RiskEvaluationRequest) -> RiskEvaluationResponse:
        """
        Executes multi-factor deterministic risk calculation.
        """
        # Resolve raw factors
        det_conf = req.detection_confidence if req.detection_confidence is not None else 0.85
        beh_score = req.behavioral_score if req.behavioral_score is not None else 0.70
        ti_conf = req.threat_intel_confidence if req.threat_intel_confidence is not None else 0.80

        asset_crit = req.asset_criticality
        if asset_crit is None:
            asset_crit = cls.evaluate_asset_criticality(req.assets or [])

        user_priv = req.user_privilege
        if user_priv is None:
            user_priv = cls.evaluate_user_privilege(req.users or [])

        stage_score = cls.evaluate_attack_stage(req.attack_stage)

        alerts_count = req.correlated_alerts_count if req.correlated_alerts_count is not None else 1
        alerts_factor = min(1.0, alerts_count / 5.0)

        # Compute weighted contributions
        factors_data = [
            ("attack_stage", stage_score, FACTOR_WEIGHTS["attack_stage"], f"Observed attack stage: {req.attack_stage or 'Execution'}"),
            ("asset_criticality", asset_crit, FACTOR_WEIGHTS["asset_criticality"], f"Target asset criticality index: {asset_crit:.2f}"),
            ("user_privilege", user_priv, FACTOR_WEIGHTS["user_privilege"], f"Identity privilege tier index: {user_priv:.2f}"),
            ("detection_confidence", det_conf, FACTOR_WEIGHTS["detection_confidence"], f"Telemetry detection rule confidence: {det_conf:.2f}"),
            ("threat_intel_confidence", ti_conf, FACTOR_WEIGHTS["threat_intel_confidence"], f"Threat intelligence IOC confidence with decay: {ti_conf:.2f}"),
            ("behavioral_score", beh_score, FACTOR_WEIGHTS["behavioral_score"], f"Isolation Forest ML & anomaly score: {beh_score:.2f}"),
            ("correlated_alerts", alerts_factor, FACTOR_WEIGHTS["correlated_alerts"], f"Correlated alert volume ({alerts_count} alerts correlated)"),
        ]

        total_weighted_sum = 0.0
        contributing_items: List[ContributingFactorItem] = []

        for name, raw_val, weight, desc in factors_data:
            weighted = round(raw_val * weight * 100.0, 2)
            total_weighted_sum += weighted
            contributing_items.append(
                ContributingFactorItem(
                    factor_name=name,
                    raw_value=round(raw_val, 2),
                    weight=weight,
                    weighted_score=weighted,
                    description=desc,
                )
            )

        final_risk_score = round(min(100.0, max(0.0, total_weighted_sum)), 1)

        # Severity Mapping
        if final_risk_score >= 80.0:
            severity = "CRITICAL"
        elif final_risk_score >= 60.0:
            severity = "HIGH"
        elif final_risk_score >= 40.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Business Impact Mapping
        if asset_crit >= 0.90 or user_priv >= 0.90 or final_risk_score >= 80.0:
            business_impact = "CRITICAL"
        elif final_risk_score >= 60.0 or asset_crit >= 0.60:
            business_impact = "HIGH"
        elif final_risk_score >= 40.0:
            business_impact = "MEDIUM"
        else:
            business_impact = "LOW"

        # Overall Confidence is weighted blend of detection and threat intel
        overall_confidence = round((0.6 * det_conf) + (0.4 * ti_conf), 2)

        mitre_stages = [req.attack_stage] if req.attack_stage else ["Execution", "Credential Access"]

        return RiskEvaluationResponse(
            risk_score=final_risk_score,
            severity=severity,
            confidence=overall_confidence,
            business_impact=business_impact,
            contributing_factors=contributing_items,
            mitre_stages=mitre_stages,
            evaluation_timestamp=datetime.now(timezone.utc).isoformat(),
        )


risk_engine = RiskEngine()
