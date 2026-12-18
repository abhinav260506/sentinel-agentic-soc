"use client";

import React, { useState, useEffect, useCallback, useRef } from "react";
import {
  Alert,
  Incident,
  SOCMetrics,
  RoleType,
  AlertFilterState,
} from "@/types";
import { ApiClient } from "@/lib/api";
import { SOCHeader } from "@/components/soc/SOCHeader";
import { SOCNavigation, SOCPrimaryTab } from "@/components/soc/SOCNavigation";
import { SOCOverviewDashboard } from "@/components/soc/SOCOverviewDashboard";
import { AlertQueueTable } from "@/components/soc/AlertQueueTable";
import { IncidentManagementList } from "@/components/soc/IncidentManagementList";
import { IncidentWorkspace } from "@/components/soc/IncidentWorkspace";
import { MetricsEvaluationDashboard } from "@/components/soc/MetricsEvaluationDashboard";
import { Activity, AlertTriangle } from "lucide-react";

const AUTO_REFRESH_INTERVAL_MS = 30_000; // 30 seconds

export default function SOCAnalystConsole() {
  const [activeTab, setActiveTab] = useState<SOCPrimaryTab>("overview");
  const [currentRole, setCurrentRole] = useState<RoleType>("SOC_ANALYST");
  const [autonomyLevel, setAutonomyLevel] = useState<string>("LEVEL_2_HUMAN_APPROVAL");

  // Telemetry & Records
  const [metrics, setMetrics] = useState<SOCMetrics | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);

  // Filters & Loading states
  const [alertFilters, setAlertFilters] = useState<AlertFilterState>({});
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [isCorrelating, setIsCorrelating] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Auto-refresh state
  const [autoRefreshCountdown, setAutoRefreshCountdown] = useState<number>(AUTO_REFRESH_INTERVAL_MS / 1000);
  const [autoRefreshEnabled, setAutoRefreshEnabled] = useState<boolean>(true);
  const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const countdownTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Authenticate session on mount
  const initAuth = async () => {
    try {
      await ApiClient.login("analyst", "AnalystPass123!");
    } catch {
      try {
        await ApiClient.login("admin", "AdminPass123!");
      } catch {
        // Continue with local token if available
      }
    }
  };

  // Fetch all primary operational telemetry from real backend APIs
  const fetchAllTelemetry = useCallback(async (showLoading = false) => {
    if (showLoading) setIsLoading(true);
    setIsRefreshing(true);
    setErrorMessage(null);

    try {
      const [metRes, incRes, altRes, autoRes] = await Promise.allSettled([
        ApiClient.getSOCMetrics(),
        ApiClient.listIncidents(),
        ApiClient.listAlerts(alertFilters),
        ApiClient.getAutonomyLevel(),
      ]);

      if (metRes.status === "fulfilled") setMetrics(metRes.value);
      if (incRes.status === "fulfilled") {
        setIncidents(incRes.value);
        if (!selectedIncident && incRes.value.length > 0) {
          setSelectedIncident(incRes.value[0]);
        } else if (selectedIncident) {
          const updated = incRes.value.find(
            (i) => i.incident_id === selectedIncident.incident_id
          );
          if (updated) setSelectedIncident(updated);
        }
      }
      if (altRes.status === "fulfilled") setAlerts(altRes.value);
      if (autoRes.status === "fulfilled") {
        setAutonomyLevel(autoRes.value.current_autonomy_level);
      }
    } catch (err: any) {
      setErrorMessage(err.message || "Failed to synchronize operational telemetry.");
    } finally {
      setIsLoading(false);
      setIsRefreshing(false);
      // Reset countdown after refresh
      setAutoRefreshCountdown(AUTO_REFRESH_INTERVAL_MS / 1000);
    }
  }, [alertFilters, selectedIncident]);

  // Auto-refresh: reset countdown + schedule next refresh
  const scheduleNextRefresh = useCallback(() => {
    if (refreshTimerRef.current) clearTimeout(refreshTimerRef.current);
    if (countdownTimerRef.current) clearInterval(countdownTimerRef.current);

    if (!autoRefreshEnabled) return;

    setAutoRefreshCountdown(AUTO_REFRESH_INTERVAL_MS / 1000);

    // Countdown tick every second
    countdownTimerRef.current = setInterval(() => {
      setAutoRefreshCountdown((prev) => {
        if (prev <= 1) return 0;
        return prev - 1;
      });
    }, 1000);

    // Actual refresh
    refreshTimerRef.current = setTimeout(() => {
      fetchAllTelemetry(false).then(() => scheduleNextRefresh());
    }, AUTO_REFRESH_INTERVAL_MS);
  }, [autoRefreshEnabled, fetchAllTelemetry]);

  useEffect(() => {
    initAuth().then(() => {
      fetchAllTelemetry(true).then(() => scheduleNextRefresh());
    });
    return () => {
      if (refreshTimerRef.current) clearTimeout(refreshTimerRef.current);
      if (countdownTimerRef.current) clearInterval(countdownTimerRef.current);
    };
  }, []);

  // Re-schedule when autoRefreshEnabled changes
  useEffect(() => {
    scheduleNextRefresh();
    return () => {
      if (refreshTimerRef.current) clearTimeout(refreshTimerRef.current);
      if (countdownTimerRef.current) clearInterval(countdownTimerRef.current);
    };
  }, [autoRefreshEnabled]);

  // Re-fetch alerts when filters change
  useEffect(() => {
    ApiClient.listAlerts(alertFilters)
      .then((data) => setAlerts(data))
      .catch(() => {});
  }, [alertFilters]);

  // Keyboard shortcuts
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      // Don't fire when typing in inputs/textareas
      const target = e.target as HTMLElement;
      if (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT") return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      switch (e.key) {
        case "1": setActiveTab("overview"); break;
        case "2": setActiveTab("alerts"); break;
        case "3": setActiveTab("incidents"); break;
        case "4": if (selectedIncident) setActiveTab("workspace"); break;
        case "5": setActiveTab("metrics"); break;
        case "r":
        case "R":
          fetchAllTelemetry(false);
          scheduleNextRefresh();
          break;
        case "Escape":
          setErrorMessage(null);
          break;
        default:
          break;
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [selectedIncident, fetchAllTelemetry, scheduleNextRefresh]);

  // Handle alert status update from Queue
  const handleAlertStatusUpdate = async (alertId: string, status: string, reason?: string) => {
    try {
      await ApiClient.updateAlertStatus(alertId, status, reason);
      const updated = await ApiClient.listAlerts(alertFilters);
      setAlerts(updated);
      const m = await ApiClient.getSOCMetrics();
      setMetrics(m);
    } catch (err: any) {
      alert(`Alert update failed: ${err.message}`);
    }
  };

  // Trigger deterministic correlation
  const handleTriggerCorrelation = async () => {
    setIsCorrelating(true);
    try {
      await ApiClient.triggerCorrelation();
      await fetchAllTelemetry(false);
    } catch (err: any) {
      alert(`Correlation failed: ${err.message}`);
    } finally {
      setIsCorrelating(false);
    }
  };

  const handleSelectIncident = (inc: Incident) => {
    setSelectedIncident(inc);
    setActiveTab("workspace");
  };

  const handleManualRefresh = () => {
    fetchAllTelemetry(false);
    scheduleNextRefresh();
  };

  return (
    <div className="min-h-screen bg-[#060a12] text-slate-100 flex flex-col font-sans selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* 1. Global Operational Top Header */}
      <SOCHeader
        currentRole={currentRole}
        onRoleChange={setCurrentRole}
        autonomyLevel={autonomyLevel}
        onRefresh={handleManualRefresh}
        isRefreshing={isRefreshing}
        alertCount={alerts.length}
        openIncidentCount={incidents.filter((i) => i.status !== "CLOSED").length}
        autoRefreshCountdown={autoRefreshEnabled ? autoRefreshCountdown : null}
        autoRefreshEnabled={autoRefreshEnabled}
        onToggleAutoRefresh={() => setAutoRefreshEnabled((v) => !v)}
      />

      {/* 2. Global Primary Navigation */}
      <SOCNavigation
        activeTab={activeTab}
        onTabChange={setActiveTab}
        alertBadgeCount={alerts.length}
        incidentBadgeCount={incidents.filter((i) => i.status !== "CLOSED").length}
        hasActiveIncident={!!selectedIncident}
      />

      {/* Error Ribbon */}
      {errorMessage && (
        <div className="bg-red-950/80 border-b border-red-500/40 px-6 py-2 text-xs font-mono text-red-300 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            <span>Connection Warning: {errorMessage}</span>
          </div>
          <button
            onClick={handleManualRefresh}
            className="text-red-200 underline hover:text-white"
          >
            Retry Connection
          </button>
        </div>
      )}

      {/* Main Viewport Router */}
      <main className="flex-1 overflow-y-auto">
        {activeTab === "overview" && (
          <SOCOverviewDashboard
            metrics={metrics}
            recentIncidents={incidents}
            recentAlerts={alerts}
            onSelectIncident={handleSelectIncident}
            onNavigateTab={(tab) => setActiveTab(tab)}
            isLoading={isLoading}
          />
        )}

        {activeTab === "alerts" && (
          <AlertQueueTable
            alerts={alerts}
            filters={alertFilters}
            onFilterChange={setAlertFilters}
            onStatusUpdate={handleAlertStatusUpdate}
            isLoading={isLoading}
          />
        )}

        {activeTab === "incidents" && (
          <IncidentManagementList
            incidents={incidents}
            onSelectIncident={handleSelectIncident}
            onTriggerCorrelation={handleTriggerCorrelation}
            isCorrelating={isCorrelating}
            isLoading={isLoading}
          />
        )}

        {activeTab === "workspace" && (
          <>
            {selectedIncident ? (
              <IncidentWorkspace
                incident={selectedIncident}
                onBack={() => setActiveTab("incidents")}
                onIncidentUpdated={() => fetchAllTelemetry(false)}
                isLoading={isLoading}
              />
            ) : (
              <div className="p-20 text-center text-slate-500 font-mono text-sm space-y-4">
                <p>No incident currently selected for investigation.</p>
                <button
                  onClick={() => setActiveTab("incidents")}
                  className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold transition"
                >
                  Select an Incident from Queue
                </button>
              </div>
            )}
          </>
        )}

        {activeTab === "metrics" && (
          <MetricsEvaluationDashboard
            socMetrics={metrics}
            onRefreshMetrics={() => fetchAllTelemetry(false)}
            isLoading={isLoading}
          />
        )}
      </main>

      {/* Keyboard Shortcut Help Bar (bottom) */}
      <div className="hidden lg:flex items-center gap-4 px-6 py-1.5 bg-slate-950/80 border-t border-slate-900 text-[10px] font-mono text-slate-600">
        <span className="text-slate-700">Keyboard:</span>
        {[
          { key: "1", label: "Overview" },
          { key: "2", label: "Alerts" },
          { key: "3", label: "Incidents" },
          { key: "4", label: "Workspace" },
          { key: "5", label: "Metrics" },
          { key: "R", label: "Refresh" },
          { key: "Esc", label: "Dismiss" },
        ].map(({ key, label }) => (
          <span key={key} className="flex items-center gap-1">
            <kbd className="kbd">{key}</kbd>
            <span className="text-slate-700">{label}</span>
          </span>
        ))}
        {autoRefreshEnabled && (
          <span className="ml-auto text-slate-600">
            Auto-refresh in <span className="text-cyan-700 font-bold">{autoRefreshCountdown}s</span>
          </span>
        )}
      </div>
    </div>
  );
}
