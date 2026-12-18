import {
  Alert,
  AuditLog,
  Incident,
  SecurityEvent,
  User,
  SOCMetrics,
  EvaluationMetrics,
  IncidentQAResponse,
  AlertFilterState,
  ResponseAction,
  MockAdaptersLiveState,
  GatewayStats,
  AdversarialEvalResult,
  SOCComparativeReport,
} from "@/types";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

export class ApiClient {
  private static token: string | null = null;

  static setToken(token: string | null) {
    this.token = token;
    if (typeof window !== "undefined") {
      if (token) {
        localStorage.setItem("soc_token", token);
      } else {
        localStorage.removeItem("soc_token");
      }
    }
  }

  static getToken(): string | null {
    if (this.token) return this.token;
    if (typeof window !== "undefined") {
      this.token = localStorage.getItem("soc_token");
    }
    return this.token;
  }

  static async request<T>(
    endpoint: string,
    options: RequestInit = {}
  ): Promise<T> {
    const token = this.getToken();
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...(options.headers as Record<string, string>),
    };

    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    const res = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
    });

    if (!res.ok) {
      let errBody;
      try {
        errBody = await res.json();
      } catch {
        errBody = { error: { message: `HTTP ${res.status}: ${res.statusText}` } };
      }
      throw new Error(errBody.error?.message || errBody.detail || "Request failed");
    }

    return res.json();
  }

  // --- Auth ---
  static async login(username: string, password: string) {
    const res = await this.request<{
      access_token: string;
      token_type: string;
      roles: string[];
      username: string;
    }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    this.setToken(res.access_token);
    return res;
  }

  static async getMe(): Promise<User> {
    return this.request<User>("/auth/me");
  }

  // --- Phase 8: SOC Metrics & Evaluation ---
  static async getSOCMetrics(): Promise<SOCMetrics> {
    return this.request<SOCMetrics>("/metrics/soc");
  }

  static async getEvaluationMetrics(): Promise<EvaluationMetrics> {
    return this.request<EvaluationMetrics>("/metrics/evaluation");
  }

  // --- Incidents ---
  static async listIncidents(params?: {
    status?: string;
    severity?: string;
    priority?: string;
    host?: string;
    user?: string;
  }): Promise<Incident[]> {
    const query = new URLSearchParams();
    if (params?.status) query.append("status", params.status);
    if (params?.severity) query.append("severity", params.severity);
    if (params?.priority) query.append("priority", params.priority);
    if (params?.host) query.append("host", params.host);
    if (params?.user) query.append("user", params.user);
    return this.request<Incident[]>(`/incidents/?${query.toString()}`);
  }

  static async getIncident(id: string | number): Promise<Incident> {
    return this.request<Incident>(`/incidents/${id}`);
  }

  static async updateIncident(id: string | number, data: Partial<Incident>): Promise<Incident> {
    return this.request<Incident>(`/incidents/${id}`, {
      method: "PATCH",
      body: JSON.stringify(data),
    });
  }

  static async updateIncidentStatus(id: string | number, status: string, reason?: string): Promise<Incident> {
    return this.request<Incident>(`/incidents/${id}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, reason: reason || "Updated via SOC analyst console" }),
    });
  }

  static async updateIncidentVerdict(
    id: string | number,
    verdict: string,
    notes?: string
  ): Promise<Incident> {
    return this.request<Incident>(`/incidents/${id}/verdict`, {
      method: "PATCH",
      body: JSON.stringify({ verdict, notes: notes || "" }),
    });
  }

  static async addIncidentNote(id: string | number, text: string): Promise<Incident> {
    return this.request<Incident>(`/incidents/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ text }),
    });
  }

  static async triggerCorrelation(): Promise<Incident[]> {
    return this.request<Incident[]>("/incidents/correlate", {
      method: "POST",
    });
  }

  static async getIncidentTimeline(id: string | number): Promise<any[]> {
    return this.request<any[]>(`/incidents/${id}/timeline`);
  }

  static async getIncidentGraph(id: string | number): Promise<any> {
    return this.request<any>(`/incidents/${id}/graph`);
  }

  static async getIncidentRelatedAlerts(id: string | number): Promise<Alert[]> {
    return this.request<Alert[]>(`/incidents/${id}/alerts`);
  }

  static async getIncidentEntities(id: string | number): Promise<any> {
    return this.request<any>(`/incidents/${id}/entities`);
  }

  // --- Phase 8: Grounded Incident Q&A ---
  static async askIncidentQA(id: string | number, question: string): Promise<IncidentQAResponse> {
    return this.request<IncidentQAResponse>(`/incidents/${id}/qa`, {
      method: "POST",
      body: JSON.stringify({ question }),
    });
  }

  // --- Alerts & Filtering ---
  static async listAlerts(filters?: AlertFilterState): Promise<Alert[]> {
    const query = new URLSearchParams();
    if (filters?.severity) query.append("severity", filters.severity);
    if (filters?.status) query.append("status", filters.status);
    if (filters?.source) query.append("source", filters.source);
    if (filters?.detection_rule) query.append("detection_rule", filters.detection_rule);
    if (filters?.detection_type) query.append("detection_type", filters.detection_type);
    if (filters?.entity) query.append("entity", filters.entity);
    if (filters?.host) query.append("host", filters.host);
    if (filters?.user) query.append("user", filters.user);
    if (filters?.mitre_technique) query.append("mitre_technique", filters.mitre_technique);
    if (filters?.min_confidence !== undefined) query.append("min_confidence", filters.min_confidence.toString());
    query.append("limit", "100");
    return this.request<Alert[]>(`/alerts/?${query.toString()}`);
  }

  static async getAlert(id: string | number): Promise<Alert> {
    return this.request<Alert>(`/alerts/${id}`);
  }

  static async getAlertEvidence(id: string | number): Promise<any> {
    return this.request<any>(`/alerts/${id}/evidence`);
  }

  static async updateAlertStatus(id: string | number, status: string, reason?: string): Promise<Alert> {
    return this.request<Alert>(`/alerts/${id}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, reason: reason || "Status updated by analyst" }),
    });
  }

  // --- Autonomous Investigation & Trace ---
  static async startInvestigation(incidentId: string | number): Promise<any> {
    return this.request<any>(`/investigations/${incidentId}/start`, {
      method: "POST",
    });
  }

  static async getLatestInvestigation(incidentId: string | number): Promise<any> {
    return this.request<any>(`/investigations/incident/${incidentId}/latest`);
  }

  static async getInvestigationTrace(investigationId: string | number): Promise<any[]> {
    return this.request<any[]>(`/investigations/${investigationId}/trace`);
  }

  // --- Response, Containment & Human Approval ---
  static async getResponseActions(incidentId?: string): Promise<ResponseAction[]> {
    const query = incidentId ? `?incident_id=${incidentId}` : "";
    return this.request<ResponseAction[]>(`/response/actions${query}`);
  }

  static async generateRecommendations(incidentId: string): Promise<ResponseAction[]> {
    return this.request<ResponseAction[]>(`/response/incidents/${incidentId}/recommendations`, {
      method: "POST",
    });
  }

  static async handleResponseDecision(
    actionId: string,
    decision: "APPROVE" | "REJECT" | "MODIFY",
    token?: string | null,
    notes?: string,
    modifications?: { target?: string; reason?: string }
  ): Promise<ResponseAction> {
    return this.request<ResponseAction>(`/response/actions/${actionId}/decision`, {
      method: "POST",
      body: JSON.stringify({
        decision,
        approval_token: token,
        notes: notes || "",
        modifications: modifications || null,
      }),
    });
  }

  static async rollbackResponseAction(actionId: string): Promise<ResponseAction> {
    return this.request<ResponseAction>(`/response/actions/${actionId}/rollback`, {
      method: "POST",
    });
  }

  static async getAutonomyLevel(): Promise<{ current_autonomy_level: string; supported_levels: string[]; history: any[] }> {
    return this.request<any>("/response/policy/autonomy");
  }

  static async setAutonomyLevel(level: string, reason: string): Promise<any> {
    return this.request<any>("/response/policy/autonomy", {
      method: "POST",
      body: JSON.stringify({ autonomy_level: level, reason }),
    });
  }

  static async getMockAdaptersState(): Promise<MockAdaptersLiveState> {
    return this.request<MockAdaptersLiveState>("/response/adapters/live-state");
  }

  // --- Security Events & Audit Logs ---
  static async listEvents(params?: { event_type?: string; host?: string; limit?: number }): Promise<SecurityEvent[]> {
    const query = new URLSearchParams();
    if (params?.event_type) query.append("event_type", params.event_type);
    if (params?.host) query.append("host", params.host);
    if (params?.limit) query.append("limit", params.limit.toString());
    return this.request<SecurityEvent[]>(`/events/?${query.toString()}`);
  }

  static async listAuditLogs(): Promise<AuditLog[]> {
    return this.request<AuditLog[]>("/audit/");
  }

  // --- Phase 9: AI Security & Evaluation ---
  static async getGatewayStats(): Promise<GatewayStats> {
    return this.request<GatewayStats>("/security/gateway/stats");
  }

  static async runAdversarialEvaluation(): Promise<AdversarialEvalResult> {
    return this.request<AdversarialEvalResult>("/security/evaluation/adversarial");
  }

  static async getSOCComparison(): Promise<SOCComparativeReport> {
    return this.request<SOCComparativeReport>("/security/evaluation/soc-comparison");
  }

  // --- Health ---
  static async getHealth() {
    return this.request<{ status: string; version: string; timestamp: string }>("/health");
  }

  // --- Institutional SOC Memory & Continuous Feedback ---
  static async getSimilarIncidents(incidentId: string): Promise<any> {
    return this.request<any>(`/feedback/incidents/${incidentId}/similar`);
  }

  static async searchSimilarIncidents(query: string): Promise<any> {
    return this.request<any>(`/feedback/similar-incidents?q=${encodeURIComponent(query)}`);
  }

  static async recordAnalystFeedback(payload: {
    target_type: string;
    target_id: string;
    feedback_type: string;
    original_value?: string;
    adjusted_value: string;
    rule_id?: string;
    notes?: string;
  }): Promise<any> {
    return this.request<any>("/feedback/", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  static async getFeedbackTuningStats(): Promise<any> {
    return this.request<any>("/feedback/tuning-stats");
  }
}
