"use client";

import React, { useEffect, useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Shield,
  Clock,
  UserCheck,
  Activity,
  Radio,
  RefreshCw,
  Timer,
  Pause,
  Play,
} from "lucide-react";
import { RoleType } from "@/types";

interface SOCHeaderProps {
  currentRole: RoleType;
  onRoleChange: (role: RoleType) => void;
  autonomyLevel: string;
  onRefresh: () => void;
  isRefreshing: boolean;
  alertCount: number;
  openIncidentCount: number;
  autoRefreshCountdown?: number | null;
  autoRefreshEnabled?: boolean;
  onToggleAutoRefresh?: () => void;
}

export const SOCHeader: React.FC<SOCHeaderProps> = ({
  currentRole,
  onRoleChange,
  autonomyLevel,
  onRefresh,
  isRefreshing,
  alertCount,
  openIncidentCount,
  autoRefreshCountdown = null,
  autoRefreshEnabled = true,
  onToggleAutoRefresh,
}) => {
  const [timeUtc, setTimeUtc] = useState("");
  const [timeLocal, setTimeLocal] = useState("");

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setTimeUtc(now.toUTCString().slice(17, 25) + " UTC");
      setTimeLocal(now.toLocaleTimeString());
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  // Posture tier based on open incidents
  const posture =
    openIncidentCount >= 3 ? "CRITICAL" : openIncidentCount >= 1 ? "ELEVATED" : "NORMAL";

  const postureStyles = {
    CRITICAL: {
      cls: "bg-red-500/15 text-red-400 border-red-500/35",
      dotCls: "bg-red-400",
    },
    ELEVATED: {
      cls: "bg-amber-500/15 text-amber-400 border-amber-500/35",
      dotCls: "bg-amber-400",
    },
    NORMAL: {
      cls: "bg-emerald-500/15 text-emerald-400 border-emerald-500/35",
      dotCls: "bg-emerald-400",
    },
  }[posture];

  const autonomyShortLabel = autonomyLevel
    .replace("LEVEL_0_OBSERVE", "L0 · Observe")
    .replace("LEVEL_1_RECOMMEND", "L1 · Recommend")
    .replace("LEVEL_2_HUMAN_APPROVAL", "L2 · Supervised")
    .replace("LEVEL_3_CONTROLLED_AUTONOMOUS", "L3 · Autonomous");

  // Auto-refresh ring progress (0-100%)
  const refreshPct = autoRefreshCountdown != null
    ? Math.round((autoRefreshCountdown / 30) * 100)
    : 100;
  const circumference = 2 * Math.PI * 7; // r=7
  const strokeOffset = circumference * (1 - refreshPct / 100);

  return (
    <header className="w-full bg-[#08101e]/95 backdrop-blur-md border-b border-slate-800/80 px-4 md:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3 sticky top-0 z-50 shadow-[0_2px_20px_rgba(0,0,0,0.5)]">
      {/* ── Brand & Threat Posture ── */}
      <div className="flex items-center gap-3 md:gap-4">
        <div className="flex items-center gap-2.5">
          {/* Logo */}
          <div className="relative p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/25 text-cyan-400 shadow-[0_0_16px_rgba(6,182,212,0.2)]">
            <Shield className="w-5 h-5" />
            {posture === "CRITICAL" && (
              <span className="absolute -top-1 -right-1 w-2.5 h-2.5 rounded-full bg-red-500 border-2 border-[#08101e] animate-pulse" />
            )}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-bold text-base text-slate-100 tracking-widest font-mono uppercase">
                AEGIS
              </span>
              <span className="text-[10px] uppercase px-1.5 py-0.5 rounded font-mono font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/25">
                v1.0 · SOC
              </span>
            </div>
            <p className="text-[10px] text-slate-400 font-mono hidden sm:block">
              Agentic Engine for Intelligent Security Investigation & Response
            </p>
          </div>
        </div>

        <div className="h-6 w-px bg-slate-800 hidden sm:block" />

        {/* Live Threat Posture Badge */}
        <div className={`flex items-center gap-2 px-2.5 py-1 rounded-full border text-xs font-mono font-semibold ${postureStyles.cls}`}>
          <span className={`relative flex w-2 h-2`}>
            <span className={`animate-ping absolute inline-flex h-full w-full rounded-full ${postureStyles.dotCls} opacity-60`} />
            <span className={`relative inline-flex rounded-full w-2 h-2 ${postureStyles.dotCls}`} />
          </span>
          <span>POSTURE: {posture}</span>
        </div>
      </div>

      {/* ── Center: Clocks + Stream ── */}
      <div className="hidden xl:flex items-center gap-4 text-xs font-mono text-slate-400">
        {/* Operational Clock */}
        <div className="flex items-center gap-2 bg-slate-900/70 px-3 py-1.5 rounded-md border border-slate-800">
          <Clock className="w-3.5 h-3.5 text-cyan-400" />
          <span className="text-slate-200">{timeUtc}</span>
          <span className="text-slate-700">|</span>
          <span className="text-slate-400">{timeLocal} LOC</span>
        </div>

        {/* Live Feed */}
        <div className="flex items-center gap-2 bg-slate-900/70 px-3 py-1.5 rounded-md border border-slate-800">
          <Radio className="w-3.5 h-3.5 text-emerald-400 animate-pulse" />
          <span className="text-slate-300 font-semibold">LIVE:</span>
          <span className={`font-bold ${alertCount > 0 ? "text-cyan-400" : "text-slate-400"}`}>
            {alertCount} Alert{alertCount !== 1 ? "s" : ""}
          </span>
          <span className="text-slate-700">•</span>
          <span className={`font-bold ${openIncidentCount > 0 ? "text-amber-400" : "text-slate-400"}`}>
            {openIncidentCount} Incident{openIncidentCount !== 1 ? "s" : ""}
          </span>
        </div>
      </div>

      {/* ── Right: Controls ── */}
      <div className="flex items-center gap-2">
        {/* Autonomy Level Badge */}
        <div className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded border border-purple-500/25 bg-purple-500/8 text-purple-300 text-xs font-mono">
          <Activity className="w-3.5 h-3.5 text-purple-400" />
          <span className="hidden md:inline">{autonomyShortLabel}</span>
          <span className="md:hidden">{autonomyLevel.replace("LEVEL_", "L").split("_")[0]}</span>
        </div>

        {/* Role Selector */}
        <div className="flex items-center gap-1.5 bg-slate-900/80 border border-slate-800 rounded-md px-2.5 py-1 text-xs">
          <UserCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <select
            value={currentRole}
            onChange={(e) => onRoleChange(e.target.value as RoleType)}
            className="bg-transparent text-slate-200 font-mono text-xs focus:outline-none cursor-pointer max-w-[130px]"
          >
            <option value="SOC_ANALYST" className="bg-slate-900">SOC Analyst (Alice)</option>
            <option value="SOC_MANAGER" className="bg-slate-900">SOC Manager (Bob)</option>
            <option value="SECURITY_ENGINEER" className="bg-slate-900">Security Engineer</option>
            <option value="ADMIN" className="bg-slate-900">Admin (Root)</option>
            <option value="AUDITOR" className="bg-slate-900">Auditor (Compliance)</option>
          </select>
        </div>

        {/* Auto-refresh toggle */}
        {onToggleAutoRefresh && (
          <button
            onClick={onToggleAutoRefresh}
            title={autoRefreshEnabled ? "Pause auto-refresh" : "Enable auto-refresh"}
            className={`p-1.5 rounded-md border transition ${
              autoRefreshEnabled
                ? "bg-cyan-950/30 border-cyan-800/40 text-cyan-400 hover:bg-cyan-950/50"
                : "bg-slate-800 border-slate-700 text-slate-500 hover:bg-slate-700"
            }`}
          >
            {autoRefreshEnabled ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
          </button>
        )}

        {/* Refresh Button with countdown ring */}
        <button
          onClick={onRefresh}
          disabled={isRefreshing}
          className="relative p-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition disabled:opacity-50 group"
          title={`Refresh live telemetry${autoRefreshEnabled && autoRefreshCountdown != null ? ` (auto in ${autoRefreshCountdown}s)` : ""}`}
        >
          {/* Countdown SVG ring */}
          {autoRefreshEnabled && autoRefreshCountdown != null && !isRefreshing && (
            <svg
              className="absolute inset-0 w-full h-full -rotate-90 pointer-events-none"
              viewBox="0 0 20 20"
            >
              <circle
                cx="10" cy="10" r="7"
                fill="none"
                stroke="rgba(6,182,212,0.12)"
                strokeWidth="2"
              />
              <circle
                cx="10" cy="10" r="7"
                fill="none"
                stroke="rgba(6,182,212,0.45)"
                strokeWidth="2"
                strokeDasharray={`${circumference}`}
                strokeDashoffset={`${strokeOffset}`}
                strokeLinecap="round"
                style={{ transition: "stroke-dashoffset 0.9s linear" }}
              />
            </svg>
          )}
          <RefreshCw className={`w-4 h-4 relative z-10 ${isRefreshing ? "animate-spin text-cyan-400" : ""}`} />
        </button>
      </div>
    </header>
  );
};
