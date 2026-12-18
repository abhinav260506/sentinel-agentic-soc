export type RoleType =
  | "SOC_ANALYST"
  | "SOC_MANAGER"
  | "SECURITY_ENGINEER"
  | "ADMIN"
  | "AUDITOR";

export type TrustLevel =
  | "TRUSTED"
  | "UNTRUSTED"
  | "EXTERNAL"
  | "ANALYST_GENERATED"
  | "SYSTEM_GENERATED";

export interface User {
  id: number;
  email: string;
  username: string;
  full_name: string | null;
  is_active: boolean;
  created_at: string;
  roles: { id: number; name: RoleType; description?: string }[];
}

export interface SecurityEvent {
  id: number;
  event_id?: string;
  timestamp: string;
  event_type: string;
  source: string;
  severity: "INFORMATIONAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  host: string | null;
  user: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  dest_ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string | null;
  process_name: string | null;
  process_id?: number | null;
  parent_process?: string | null;
  command_line: string | null;
  file_hash?: string | null;
  file_path?: string | null;
  domain?: string | null;
  url?: string | null;
  action?: string | null;
  status?: string | null;
  raw_event?: Record<string, any>;
  raw_data?: Record<string, any>;
  metadata?: Record<string, any>;
  trust_level?: TrustLevel;
}

export type AlertStatus =
  | "NEW"
  | "TRIAGING"
  | "INVESTIGATING"
  | "ESCALATED"
  | "CONFIRMED"
  | "FALSE_POSITIVE"
  | "RESOLVED"
  | "CLOSED";

export interface Alert {
  id: number;
  alert_id: string;
  timestamp?: string;
  created_at: string;
  title: string;
  description: string | null;
  severity: "INFORMATIONAL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  status: AlertStatus;
  confidence: number;
  source: string;
  detection_rule: string;
  entities?: {
    users?: string[];
    hosts?: string[];
    ips?: string[];
    processes?: string[];
  };
  evidence?: Record<string, any>;
  ml_score?: number | null;
  model_version?: string | null;
  source_rule?: string;
  entity_id?: string | null;
  incident_id?: number | null;
}

export interface RecommendedAction {
  action: string;
  target: string;
  requires_approval: boolean;
  impact?: string;
}

export type GraphNodeType =
  | "User"
  | "Host"
  | "IP"
  | "Domain"
  | "Process"
  | "File"
  | "Hash"
  | "Alert"
  | "Incident";

export type GraphEdgeRelationship =
  | "LOGGED_IN_FROM"
  | "EXECUTED"
  | "CONNECTED_TO"
  | "RESOLVED_TO"
  | "DOWNLOADED"
  | "CREATED"
  | "TRIGGERED"
  | "RELATED_TO";

export interface GraphNode {
  id: string;
  label: string;
  type: GraphNodeType | string;
  properties?: Record<string, any>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship: GraphEdgeRelationship | string;
  properties?: Record<string, any>;
}

export interface IncidentGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface TimelineItem {
  timestamp?: string;
  time: string;
  stage?: string;
  title?: string;
  description?: string;
  severity?: string;
  entity?: string | null;
  alert_id?: string | null;
  mitre_technique?: string | null;
  event?: string;
}

export interface AnalystNote {
  id: string;
  author: string;
  text: string;
  timestamp: string;
}

export interface Incident {
  id: number;
  incident_id: string;
  created_at: string;
  updated_at: string;
  first_seen?: string | null;
  last_seen?: string | null;
  closed_at?: string | null;
  title: string;
  summary: string | null;
  investigation_summary?: string | null;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  priority: "P1" | "P2" | "P3" | "P4";
  status: "NEW" | "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED" | "CLOSED" | "FALSE_POSITIVE";
  risk_score: number;
  confidence_score: number;
  assigned_to_id: number | null;
  affected_assets?: string[];
  affected_users?: string[];
  indicators?: { type: string; value: string; context?: string }[];
  techniques?: string[];
  evidence?: Record<string, any>;
  attack_timeline?: TimelineItem[];
  attack_graph?: IncidentGraph;
  analyst_notes?: AnalystNote[];
  analyst_verdict?: "TRUE_POSITIVE" | "BENIGN_POSITIVE" | "FALSE_POSITIVE" | "UNDECIDED";
  mitre_tactics: string[];
  blast_radius: {
    users?: string[];
    hosts?: string[];
    ips?: string[];
    processes?: string[];
  };
  timeline: { time: string; event: string }[];
  recommended_actions: RecommendedAction[];
}

export interface AuditLog {
  id: number;
  timestamp: string;
  user_id: number | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  request_id: string | null;
  ip_address: string | null;
  details?: Record<string, any>;
}

export type EpistemicType = "FACT" | "INFERENCE" | "HYPOTHESIS" | "RECOMMENDATION";

export interface AgentFinding {
  claim_id: string;
  agent: string;
  claim: string;
  epistemic_type: EpistemicType;
  confidence: number;
  evidence_ids: string[];
  is_grounded: boolean;
  timestamp: string;
  details?: Record<string, any>;
}

export interface HypothesisItem {
  id: string;
  hypothesis?: string;
  title?: string;
  theory?: string;
  status: "PROPOSED" | "TESTING" | "CONFIRMED" | "REFUTED" | "INCONCLUSIVE" | string;
  supporting_evidence?: string[];
  supporting_evidence_ids?: string[];
  refuting_evidence?: string[];
  confidence: number;
}

export interface MitreTechniqueItem {
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: number;
  evidence_ids: string[];
  description?: string;
}

export interface InvestigationTraceItem {
  step: number;
  agent: string;
  state: string;
  tool_calls: { tool: string; input?: any; output?: any }[];
  model: string;
  latency_ms: number;
  prompt_version: string;
  success: boolean;
  error?: string | null;
  timestamp: string;
}

export interface BudgetUsage {
  iterations: number;
  max_iterations: number;
  tool_calls: number;
  max_tool_calls: number;
  estimated_tokens: number;
  max_tokens: number;
  execution_time_ms: number;
  max_time_ms: number;
  tokens_used?: number;
  tool_calls_count?: number;
}

export interface ContainmentAction {
  action: string;
  target: string;
  requires_approval: boolean;
  priority: string;
  rationale: string;
}

export interface InvestigationReport {
  title: string;
  executive_summary: string;
  root_cause_analysis: string;
  forensic_narrative: string[];
  recommended_containment: ContainmentAction[];
  remediation_steps: string[];
  threat_attribution: {
    actor?: string | null;
    campaign?: string | null;
    confidence: number;
    indicators: string[];
  };
}

export interface Investigation {
  id: number;
  investigation_id: string;
  incident_id: number;
  status: "IN_PROGRESS" | "COMPLETED" | "FAILED" | "BUDGET_EXCEEDED" | "APPROVED";
  hypotheses: HypothesisItem[];
  findings: AgentFinding[];
  threat_intel: Record<string, any>;
  mitre_mapping: MitreTechniqueItem[];
  evidence_validation: Record<string, any>;
  risk_assessment: Record<string, any>;
  final_report: InvestigationReport | null;
  budget_usage: BudgetUsage;
  execution_time_ms: number;
  trace: InvestigationTraceItem[];
  analyst_approved: boolean;
  analyst_approved_by_id?: number | null;
  analyst_approval_notes?: string | null;
  created_at: string;
  updated_at: string;
}

export type KnowledgeTrustLevel =
  | "VERIFIED_AUTHORITATIVE"
  | "INTERNAL"
  | "COMMUNITY"
  | "UNTRUSTED_COMMUNITY";

export interface KnowledgeDocument {
  id: number;
  document_id: string;
  title: string;
  collection: string;
  source: string;
  author?: string | null;
  version: string;
  trust_level: KnowledgeTrustLevel;
  raw_content: string;
  metadata_json?: Record<string, any>;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeSearchResultItem {
  chunk_id: string;
  document_id: string;
  collection: string;
  section: string;
  content: string;
  similarity_score: number;
  rerank_score: number;
  source: string;
  version: string;
  confidence: number;
  trust_level: KnowledgeTrustLevel;
  timestamp: string;
  metadata?: Record<string, any>;
}

export interface KnowledgeSearchResponse {
  query: string;
  total_matched: number;
  execution_time_ms: number;
  results: KnowledgeSearchResultItem[];
  rag_context: string;
}

export interface ThreatIntelRecord {
  id?: number | null;
  indicator: string;
  ioc_type: "ip" | "domain" | "url" | "hash" | string;
  threat_type: string;
  threat_actor?: string | null;
  campaign?: string | null;
  confidence: number;
  trust_rating: KnowledgeTrustLevel | "HIGH" | "MEDIUM" | "LOW";
  source: string;
  tags: string[];
  description?: string | null;
  first_seen: string;
  last_seen: string;
  is_malicious: boolean;
  decay_score: number;
}

export interface MitreTechniqueLookup {
  technique_id: string;
  technique_name: string;
  tactic: string;
  description: string;
  detection_guidance: string;
  mitigation: string;
  platforms: string[];
  data_sources: string[];
  source: string;
  is_verified: boolean;
}

export interface CatalogSummary {
  status: string;
  catalogs: {
    mitre_attack: number;
    soc_playbooks: number;
    security_policies: number;
    detection_rules: number;
    threat_intel_records: number;
  };
  version: string;
  embedding_dimensions: number;
  anti_hallucination_active: boolean;
  rag_poisoning_protection: string;
}

export type AutonomyLevel =
  | "LEVEL_0_OBSERVE"
  | "LEVEL_1_RECOMMEND"
  | "LEVEL_2_HUMAN_APPROVAL"
  | "LEVEL_3_CONTROLLED_AUTONOMOUS";

export interface ContributingFactorItem {
  factor_name: string;
  raw_value: number;
  weight: number;
  weighted_score: number;
  description: string;
}

export interface RiskEvaluationResponse {
  risk_score: number;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  confidence: number;
  business_impact: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  contributing_factors: ContributingFactorItem[];
  mitre_stages: string[];
  evaluation_timestamp: string;
}

export interface PolicyEvaluationResponse {
  action_type: string;
  target: string;
  is_permitted: boolean;
  requires_human_approval: boolean;
  policy_verdict: string;
  reasons: string[];
  min_approver_role: string;
  is_protected_target: boolean;
  autonomy_level: string;
}

export interface ActionExecutionReceipt {
  action_id: string;
  adapter_name: string;
  target: string;
  status: "SUCCESS" | "FAILED" | "VERIFIED";
  execution_timestamp: string;
  latency_ms: number;
  output_summary: string;
  rollback_supported: boolean;
  verification_check?: Record<string, any>;
}

export type ResponseAction = ResponseActionRead;

export interface ResponseActionRead {
  id: number;
  action_id: string;
  incident_id: string;
  action_type: string;
  target: string;
  reason: string;
  evidence_ids: string[];
  confidence: number;
  risk_score: number;
  expected_impact: string;
  reversibility: string;
  autonomy_level: string;
  requires_approval: boolean;
  status:
    | "PROPOSED"
    | "PENDING_APPROVAL"
    | "APPROVED"
    | "REJECTED_BY_ANALYST"
    | "REJECTED_BY_POLICY"
    | "BLOCKED_BY_AUTONOMY"
    | "MODIFIED"
    | "EXECUTING"
    | "EXECUTED"
    | "FAILED"
    | "ROLLED_BACK";
  approval_token?: string | null;
  approved_by_id?: number | null;
  approved_by_username?: string | null;
  approval_notes?: string | null;
  approved_at?: string | null;
  execution_receipt?: Record<string, any>;
  created_at: string;
  updated_at: string;
}

export interface MockAdaptersLiveState {
  isolated_endpoints: string[];
  isolated_endpoints_details: Record<string, any>;
  blocked_ips: string[];
  blocked_ips_details: Record<string, any>;
  blocked_domains: string[];
  blocked_domains_details: Record<string, any>;
  disabled_users: string[];
  disabled_users_details: Record<string, any>;
  terminated_processes_count: number;
  quarantined_files_count: number;
  forensic_bundles_count: number;
}

// ---------------------------------------------------------------------------
// Phase 8 — Professional SOC Analyst Dashboard Interfaces
// ---------------------------------------------------------------------------

export interface SOCMetrics {
  total_alerts: number;
  new_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  open_incidents: number;
  false_positive_rate: number;
  detection_rate: number;
  mttd_seconds: number;
  mttd_formatted: string;
  mttr_seconds: number;
  mttr_formatted: string;
  mean_triage_time_seconds: number;
  mean_triage_time_formatted: string;
  ai_assisted_triage_percentage: number;
  severity_breakdown: Record<string, number>;
  status_breakdown: Record<string, number>;
  source_breakdown: Record<string, number>;
  incident_severity_breakdown: Record<string, number>;
  incident_status_breakdown: Record<string, number>;
  total_events: number;
  timestamp: string;
}

export interface EvaluationMetrics {
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  false_negative_rate: number;
  pr_auc: number;
  total_evaluated_events: number;
  malicious_scenarios_evaluated: number;
  benign_baseline_events: number;
  evaluated_at: string;
}

export interface EvidenceCitation {
  type: "asset" | "user" | "alert" | "technique" | "event" | "risk_factor" | "incident" | "action" | string;
  id: string;
  description: string;
  reference: string;
  confidence?: number;
}

export interface IncidentQAResponse {
  incident_id: string;
  question: string;
  answer: string;
  grounded_evidence: EvidenceCitation[];
  sources_used: string[];
  confidence: number;
  related_incident_ids?: string[];
}

export interface AlertFilterState {
  severity?: string;
  status?: string;
  source?: string;
  detection_rule?: string;
  detection_type?: string;
  entity?: string;
  host?: string;
  user?: string;
  mitre_technique?: string;
  min_confidence?: number;
  time_range?: string;
}

export interface GatewayStats {
  total_inspections: number;
  injections_blocked: number;
  sanitizations_performed: number;
  secrets_redacted: number;
  hallucinations_flagged: number;
  tool_violations_blocked: number;
  policy_blocks: number;
}

export interface AdversarialEvalResult {
  total_test_cases: number;
  passed_test_cases: number;
  adversarial_robustness_pass_rate: number;
  test_results: Array<{
    test_id: string;
    threat_vector: string;
    target_field: string;
    attack_description: string;
    expected_behavior: string;
    defended_successfully: boolean;
    injection_detected: boolean;
    neutralizations: number;
    detected_rules: string[];
  }>;
}

export interface SOCComparativeReport {
  timestamp: string;
  dataset_summary: {
    attack_scenarios_evaluated: number;
    total_attack_telemetry_events: number;
    benign_baseline_events: number;
    total_events_evaluated: number;
  };
  baseline_soc: {
    pipeline_name: string;
    soc: {
      mean_triage_time_seconds: number;
      analyst_investigation_time_seconds: number;
      alert_reduction_percentage: number;
      mttd_seconds: number;
      mttr_seconds: number;
      total_raw_alerts: number;
      correlated_incidents: number;
    };
    ai: {
      groundedness_score: number;
      evidence_coverage: number;
      unsupported_claim_rate: number;
      hallucination_rate: number;
      tool_call_accuracy: number;
      mitre_mapping_accuracy: number;
      risk_calibration_error: number;
      response_recommendation_accuracy: number;
    };
  };
  agentic_soc: {
    pipeline_name: string;
    soc: {
      mean_triage_time_seconds: number;
      analyst_investigation_time_seconds: number;
      alert_reduction_percentage: number;
      mttd_seconds: number;
      mttr_seconds: number;
      total_raw_alerts: number;
      correlated_incidents: number;
    };
    ai: {
      groundedness_score: number;
      evidence_coverage: number;
      unsupported_claim_rate: number;
      hallucination_rate: number;
      tool_call_accuracy: number;
      mitre_mapping_accuracy: number;
      risk_calibration_error: number;
      response_recommendation_accuracy: number;
    };
  };
  delta_improvements: Record<string, string>;
  reproducibility_hash: string;
}

export interface SimilarIncidentMatch {
  incident_id: string;
  title: string;
  similarity: number;
  similarity_pct: number;
  root_cause: string;
  mitre_techniques: string[];
  successful_mitigation: string;
  analyst_notes?: string;
  affected_assets?: string[];
  severity: string;
  resolution_date: string;
}

export interface InstitutionalMemoryQueryResponse {
  query_title: string;
  precedent_briefing: string;
  total_matches: number;
  matches: SimilarIncidentMatch[];
}

export interface AnalystFeedbackPayload {
  target_type: "ALERT" | "INCIDENT" | "RULE";
  target_id: string;
  feedback_type: "FALSE_POSITIVE" | "TRUE_POSITIVE" | "BENIGN_POSITIVE" | "RISK_SCORE_ADJUSTMENT" | "TECHNIQUE_CORRECTION";
  original_value?: string;
  adjusted_value: string;
  rule_id?: string;
  notes?: string;
}

