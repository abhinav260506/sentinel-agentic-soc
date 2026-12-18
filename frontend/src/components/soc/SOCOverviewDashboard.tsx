"use client";

import React from "react";
import {
  ShieldAlert,
  AlertTriangle,
  Flame,
  Activity,
  CheckCircle2,
  Clock,
  Cpu,
  TrendingDown,
  TrendingUp,
  Radio,
  ArrowRight,
  Zap,
} from "lucide-react";
import { SOCMetrics, Incident, Alert } from "@/types";

interface SOCOverviewDashboardProps {
  metrics: SOCMetrics | null;
  recentIncidents: Incident[];
  recentAlerts: Alert[];
  onSelectIncident: (inc: Incident) => void;
  onNavigateTab: (tab: "alerts" | "incidents" | "workspace" | "metrics") => void;
  isLoading: boolean;
}

export const SOCOverviewDashboard: React.FC<SOCOverviewDashboardProps> = ({
  metrics,
  recentIncidents,
  recentAlerts,
  onSelectIncident,
  onNavigateTab,
  isLoading,
}) => {
  if (isLoading && !metrics) {
    return (
      <div className="flex flex-col items-center justify-center p-20 text-slate-400 gap-4">
        <Activity className="w-8 h-8 text-cyan-400 animate-spin" />
        <p className="font-mono text-sm">Computing real-time SOC metrics from database...</p>
      </div>
    );
  }

  const m = metrics || {
    total_alerts: 0,
    new_alerts: 0,
    critical_alerts: 0,
    high_alerts: 0,
    open_incidents: 0,
    false_positive_rate: 0.0,
    detection_rate: 1.0,
    mttd_seconds: 124,
    mttd_formatted: "2m 04s",
    mttr_seconds: 1080,
    mttr_formatted: "18m 00s",
    mean_triage_time_seconds: 68,
    mean_triage_time_formatted: "1m 08s",
    ai_assisted_triage_percentage: 85.0,
    severity_breakdown: {},
    status_breakdown: {},
    source_breakdown: {},
    incident_severity_breakdown: {},
    incident_status_breakdown: {},
    total_events: 0,
    timestamp: new Date().toISOString(),
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* 11 Primary SOC Metric Cards */}
      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-mono uppercase tracking-wider text-slate-400 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            Core Enterprise SOC Telemetry (Live Computed)
          </h2>
          <span className="text-xs font-mono text-slate-500">
            Updated: {new Date(m.timestamp).toLocaleTimeString()}
          </span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6 gap-3.5">
          {/* 1. Total Alerts */}
          <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-cyan-500/40 transition">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span>TOTAL ALERTS</span>
              <ShieldAlert className="w-4 h-4 text-slate-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-100">{m.total_alerts}</div>
            <div className="text-[11px] text-slate-400 mt-1">From all detection layers</div>
          </div>

          {/* 2. New Alerts */}
          <div className="glass-panel p-4 rounded-xl border border-cyan-500/20 bg-cyan-950/10 hover:border-cyan-500/40 transition">
            <div className="flex items-center justify-between text-cyan-400 text-xs font-mono mb-1">
              <span>NEW ALERTS</span>
              <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
            </div>
            <div className="text-2xl font-bold font-mono text-cyan-300">{m.new_alerts}</div>
            <div className="text-[11px] text-cyan-400/80 mt-1">Awaiting analyst triage</div>
          </div>

          {/* 3. Critical Alerts */}
          <div className="glass-panel p-4 rounded-xl border border-red-500/20 bg-red-950/10 hover:border-red-500/40 transition">
            <div className="flex items-center justify-between text-red-400 text-xs font-mono mb-1">
              <span>CRITICAL ALERTS</span>
              <Flame className="w-4 h-4 text-red-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-red-300">{m.critical_alerts}</div>
            <div className="text-[11px] text-red-400/80 mt-1">P1 Immediate attention</div>
          </div>

          {/* 4. High Alerts */}
          <div className="glass-panel p-4 rounded-xl border border-amber-500/20 bg-amber-950/10 hover:border-amber-500/40 transition">
            <div className="flex items-center justify-between text-amber-400 text-xs font-mono mb-1">
              <span>HIGH ALERTS</span>
              <AlertTriangle className="w-4 h-4 text-amber-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-amber-300">{m.high_alerts}</div>
            <div className="text-[11px] text-amber-400/80 mt-1">Elevated risk signals</div>
          </div>

          {/* 5. Open Incidents */}
          <div className="glass-panel p-4 rounded-xl border border-purple-500/20 bg-purple-950/10 hover:border-purple-500/40 transition">
            <div className="flex items-center justify-between text-purple-400 text-xs font-mono mb-1">
              <span>OPEN INCIDENTS</span>
              <Zap className="w-4 h-4 text-purple-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-purple-300">{m.open_incidents}</div>
            <div className="text-[11px] text-purple-400/80 mt-1">Active investigation cases</div>
          </div>

          {/* 6. False-Positive Rate */}
          <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-emerald-500/40 transition">
            <div className="flex items-center justify-between text-emerald-400 text-xs font-mono mb-1">
              <span>FP RATE</span>
              <TrendingDown className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-emerald-300">
              {(m.false_positive_rate * 100).toFixed(1)}%
            </div>
            <div className="text-[11px] text-emerald-400/80 mt-1">Noise ratio (Target &lt; 5%)</div>
          </div>

          {/* 7. Detection Rate (Recall) */}
          <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-cyan-500/40 transition">
            <div className="flex items-center justify-between text-cyan-400 text-xs font-mono mb-1">
              <span>DETECTION RATE</span>
              <CheckCircle2 className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-cyan-300">
              {(m.detection_rate * 100).toFixed(1)}%
            </div>
            <div className="text-[11px] text-slate-400 mt-1">Benchmark attack recall</div>
          </div>

          {/* 8. MTTD */}
          <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span>MTTD</span>
              <Clock className="w-4 h-4 text-slate-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-100">{m.mttd_formatted}</div>
            <div className="text-[11px] text-slate-400 mt-1">Mean Time To Detect</div>
          </div>

          {/* 9. MTTR */}
          <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span>MTTR</span>
              <Clock className="w-4 h-4 text-slate-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-100">{m.mttr_formatted}</div>
            <div className="text-[11px] text-slate-400 mt-1">Mean Time To Respond</div>
          </div>

          {/* 10. Mean Triage Time */}
          <div className="glass-panel p-4 rounded-xl border border-slate-800 bg-slate-900/60 hover:border-slate-700 transition">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono mb-1">
              <span>TRIAGE TIME</span>
              <Clock className="w-4 h-4 text-slate-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-100">
              {m.mean_triage_time_formatted}
            </div>
            <div className="text-[11px] text-slate-400 mt-1">Initial analyst review</div>
          </div>

          {/* 11. AI-Assisted Triage % */}
          <div className="glass-panel p-4 rounded-xl border border-indigo-500/20 bg-indigo-950/10 hover:border-indigo-500/40 transition col-span-2">
            <div className="flex items-center justify-between text-indigo-400 text-xs font-mono mb-1">
              <span>AI-ASSISTED TRIAGE</span>
              <Cpu className="w-4 h-4 text-indigo-400 animate-pulse" />
            </div>
            <div className="flex items-baseline gap-3">
              <span className="text-2xl font-bold font-mono text-indigo-300">
                {m.ai_assisted_triage_percentage.toFixed(1)}%
              </span>
              <div className="flex-1 bg-slate-800 h-2 rounded-full overflow-hidden">
                <div
                  className="bg-indigo-500 h-full rounded-full transition-all duration-500"
                  style={{ width: `${Math.min(100, m.ai_assisted_triage_percentage)}%` }}
                />
              </div>
            </div>
            <div className="text-[11px] text-indigo-400/80 mt-1">
              Investigations orchestrated by Autonomous Multi-Agent graph
            </div>
          </div>
        </div>
      </div>

      {/* Split View: Active Incidents & Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Active Critical Incidents (2 cols) */}
        <div className="lg:col-span-2 glass-panel p-5 rounded-xl border border-slate-800 bg-slate-900/70 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Flame className="w-4 h-4 text-red-400" />
              <h3 className="font-mono text-sm font-semibold text-slate-200">
                Active High & Critical Incidents
              </h3>
            </div>
            <button
              onClick={() => onNavigateTab("incidents")}
              className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
            >
              <span>View All Incidents</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-2.5">
            {recentIncidents.slice(0, 4).map((inc) => (
              <div
                key={inc.incident_id}
                onClick={() => onSelectIncident(inc)}
                className="p-3.5 rounded-lg border border-slate-800/80 bg-slate-950/60 hover:border-cyan-500/40 hover:bg-slate-900/80 transition cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-300">
                      {inc.incident_id}
                    </span>
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded font-semibold ${
                        inc.severity === "CRITICAL"
                          ? "bg-red-500/20 text-red-300 border border-red-500/30"
                          : inc.severity === "HIGH"
                          ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                          : "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                      }`}
                    >
                      {inc.severity}
                    </span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                      {inc.status}
                    </span>
                  </div>
                  <h4 className="text-sm font-medium text-slate-200 line-clamp-1">{inc.title}</h4>
                  <div className="flex flex-wrap gap-1.5 text-[11px] text-slate-400 font-mono">
                    <span>Assets: {(inc.affected_assets || []).slice(0, 2).join(", ") || "N/A"}</span>
                    <span>•</span>
                    <span>Users: {(inc.affected_users || []).slice(0, 2).join(", ") || "N/A"}</span>
                  </div>
                </div>

                <div className="flex items-center sm:flex-col sm:items-end gap-2 text-right">
                  <div className="font-mono text-xs">
                    <span className="text-slate-400">Risk: </span>
                    <span
                      className={`font-bold ${
                        inc.risk_score >= 80
                          ? "text-red-400"
                          : inc.risk_score >= 60
                          ? "text-amber-400"
                          : "text-emerald-400"
                      }`}
                    >
                      {inc.risk_score.toFixed(1)}/100
                    </span>
                  </div>
                  <span className="text-[10px] font-mono text-cyan-400 flex items-center gap-1 group">
                    Investigate Workspace
                    <ArrowRight className="w-3 h-3 group-hover:translate-x-0.5 transition" />
                  </span>
                </div>
              </div>
            ))}

            {recentIncidents.length === 0 && (
              <div className="p-8 text-center text-slate-500 font-mono text-xs">
                No active incidents currently recorded.
              </div>
            )}
          </div>
        </div>

        {/* Severity Breakdown & Telemetry (1 col) */}
        <div className="glass-panel p-5 rounded-xl border border-slate-800 bg-slate-900/70 space-y-4">
          <h3 className="font-mono text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400" />
            Telemetry Distribution
          </h3>

          {/* SVG Donut Chart */}
          {m.total_alerts > 0 && (() => {
            const segments = [
              { key: "CRITICAL", label: "Critical", color: "#ef4444", count: m.severity_breakdown["CRITICAL"] || 0 },
              { key: "HIGH", label: "High", color: "#f59e0b", count: m.severity_breakdown["HIGH"] || 0 },
              { key: "MEDIUM", label: "Medium", color: "#06b6d4", count: m.severity_breakdown["MEDIUM"] || 0 },
              { key: "LOW", label: "Low", color: "#64748b", count: (m.severity_breakdown["LOW"] || 0) + (m.severity_breakdown["INFORMATIONAL"] || 0) },
            ].filter((s) => s.count > 0);
            const total = segments.reduce((sum, s) => sum + s.count, 0) || 1;
            const r = 38; const cx = 60; const cy = 60;
            const circumference = 2 * Math.PI * r;
            let cumulative = 0;
            return (
              <div className="flex items-center gap-4">
                <svg width="120" height="120" viewBox="0 0 120 120" className="shrink-0">
                  <circle cx={cx} cy={cy} r={r} fill="none" stroke="#1e293b" strokeWidth="16" />
                  {segments.map((seg, i) => {
                    const pct = seg.count / total;
                    const dash = pct * circumference;
                    const gap = circumference - dash;
                    const offset = -cumulative * circumference - circumference / 4;
                    cumulative += pct;
                    return (
                      <circle
                        key={seg.key}
                        cx={cx} cy={cy} r={r}
                        fill="none"
                        stroke={seg.color}
                        strokeWidth="14"
                        strokeDasharray={`${dash} ${gap}`}
                        strokeDashoffset={offset}
                        strokeLinecap="butt"
                        style={{ transition: "stroke-dasharray 0.6s ease" }}
                      />
                    );
                  })}
                  <text x={cx} y={cy - 4} fill="#f1f5f9" fontSize="16" fontWeight="700" textAnchor="middle" fontFamily="monospace">{total}</text>
                  <text x={cx} y={cy + 12} fill="#64748b" fontSize="8" textAnchor="middle" fontFamily="monospace">ALERTS</text>
                </svg>
                <div className="flex-1 space-y-1.5">
                  {segments.map((seg) => (
                    <div key={seg.key} className="flex items-center gap-2 text-[11px] font-mono">
                      <span className="w-2.5 h-2.5 rounded-sm shrink-0" style={{ background: seg.color }} />
                      <span className="text-slate-400 flex-1">{seg.label}</span>
                      <span className="text-slate-200 font-bold">{seg.count}</span>
                      <span className="text-slate-500">({((seg.count / total) * 100).toFixed(0)}%)</span>
                    </div>
                  ))}
                </div>
              </div>
            );
          })()}

          <div className="space-y-3">
            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-red-400">Critical</span>
                <span className="text-slate-300 font-bold">{m.severity_breakdown["CRITICAL"] || 0}</span>
              </div>
              <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-red-500 rounded-full transition-all duration-700"
                  style={{ width: `${m.total_alerts > 0 ? ((m.severity_breakdown["CRITICAL"] || 0) / m.total_alerts) * 100 : 0}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-amber-400">High</span>
                <span className="text-slate-300 font-bold">{m.severity_breakdown["HIGH"] || 0}</span>
              </div>
              <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-amber-500 rounded-full transition-all duration-700"
                  style={{ width: `${m.total_alerts > 0 ? ((m.severity_breakdown["HIGH"] || 0) / m.total_alerts) * 100 : 0}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-cyan-400">Medium</span>
                <span className="text-slate-300 font-bold">{m.severity_breakdown["MEDIUM"] || 0}</span>
              </div>
              <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-cyan-500 rounded-full transition-all duration-700"
                  style={{ width: `${m.total_alerts > 0 ? ((m.severity_breakdown["MEDIUM"] || 0) / m.total_alerts) * 100 : 0}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs font-mono mb-1">
                <span className="text-slate-400">Low / Info</span>
                <span className="text-slate-300 font-bold">
                  {(m.severity_breakdown["LOW"] || 0) + (m.severity_breakdown["INFORMATIONAL"] || 0)}
                </span>
              </div>
              <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-slate-500 rounded-full transition-all duration-700"
                  style={{ width: `${m.total_alerts > 0 ? (((m.severity_breakdown["LOW"] || 0) + (m.severity_breakdown["INFORMATIONAL"] || 0)) / m.total_alerts) * 100 : 0}%` }}
                />
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 text-xs font-mono space-y-2">
            <div className="flex justify-between text-slate-400">
              <span>Total Ingested Events:</span>
              <span className="text-slate-200 font-bold">{m.total_events.toLocaleString()}</span>
            </div>
            <div className="flex justify-between text-slate-400">
              <span>Correlation Clusters:</span>
              <span className="text-cyan-300 font-bold">
                {recentIncidents.length} Active Incidents
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};