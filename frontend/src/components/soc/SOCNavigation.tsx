"use client";

import React from "react";
import {
  LayoutDashboard,
  BellRing,
  FolderGit2,
  Crosshair,
  BarChart3,
  Flame,
} from "lucide-react";

export type SOCPrimaryTab = "overview" | "alerts" | "incidents" | "workspace" | "metrics";

interface SOCNavigationProps {
  activeTab: SOCPrimaryTab;
  onTabChange: (tab: SOCPrimaryTab) => void;
  alertBadgeCount?: number;
  incidentBadgeCount?: number;
  hasActiveIncident?: boolean;
}

export const SOCNavigation: React.FC<SOCNavigationProps> = ({
  activeTab,
  onTabChange,
  alertBadgeCount = 0,
  incidentBadgeCount = 0,
  hasActiveIncident = false,
}) => {
  const navItems = [
    {
      id: "overview" as SOCPrimaryTab,
      label: "SOC Overview",
      icon: LayoutDashboard,
      badge: null,
    },
    {
      id: "alerts" as SOCPrimaryTab,
      label: "Alert Queue",
      icon: BellRing,
      badge: alertBadgeCount > 0 ? alertBadgeCount : null,
      badgeColor: "bg-cyan-500/20 text-cyan-300 border-cyan-500/30",
    },
    {
      id: "incidents" as SOCPrimaryTab,
      label: "Incident Management",
      icon: FolderGit2,
      badge: incidentBadgeCount > 0 ? incidentBadgeCount : null,
      badgeColor: "bg-amber-500/20 text-amber-300 border-amber-500/30",
    },
    {
      id: "workspace" as SOCPrimaryTab,
      label: "Investigation Workspace",
      icon: Crosshair,
      badge: hasActiveIncident ? "ACTIVE" : null,
      badgeColor: "bg-purple-500/20 text-purple-300 border-purple-500/30 animate-pulse",
    },
    {
      id: "metrics" as SOCPrimaryTab,
      label: "Metrics & Evaluation",
      icon: BarChart3,
      badge: null,
    },
  ];

  return (
    <nav className="w-full bg-[#080d19] border-b border-slate-800/80 px-6 flex items-center gap-2 overflow-x-auto select-none">
      {navItems.map((item) => {
        const Icon = item.icon;
        const isActive = activeTab === item.id;

        return (
          <button
            key={item.id}
            onClick={() => onTabChange(item.id)}
            className={`flex items-center gap-2.5 px-4 py-3 text-xs font-mono font-medium tracking-wide transition relative whitespace-nowrap border-b-2 ${
              isActive
                ? "border-cyan-400 text-cyan-300 bg-cyan-950/20"
                : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/40"
            }`}
          >
            <Icon className={`w-4 h-4 ${isActive ? "text-cyan-400" : "text-slate-500"}`} />
            <span>{item.label}</span>

            {item.badge && (
              <span
                className={`text-[10px] px-1.5 py-0.5 rounded-full border font-semibold ${
                  item.badgeColor || "bg-slate-800 text-slate-300 border-slate-700"
                }`}
              >
                {item.badge}
              </span>
            )}
          </button>
        );
      })}
    </nav>
  );
};
