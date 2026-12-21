import React from "react";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "low").toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-red-500/15 text-red-300 border-red-500/40",
    high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
    medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  };
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
        styles[s] || styles.low
      }`}
    >
      {s.replace("_", " ")}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const s = (status || "").toLowerCase();
  const styles: Record<string, string> = {
    completed: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
    running: "bg-blue-500/15 text-blue-300 border-blue-500/35",
    queued: "bg-indigo-500/15 text-indigo-300 border-indigo-500/35",
    failed: "bg-red-500/15 text-red-300 border-red-500/35",
    partial: "bg-amber-500/15 text-amber-300 border-amber-500/35",
    timeout: "bg-orange-500/15 text-orange-300 border-orange-500/35",
    unavailable: "bg-slate-700/40 text-slate-300 border-slate-600/60",
    not_applicable: "bg-slate-800 text-slate-300 border-slate-700",
    skipped: "bg-slate-800 text-slate-400 border-slate-700",
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize ${
        styles[s] || styles.skipped
      }`}
    >
      {s.replace("_", " ")}
    </span>
  );
}

export function formatRelativeDate(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(/T.*(?:Z|[+-]\d\d:\d\d)$/i.test(iso) ? iso : iso + "Z");
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatBytes(bytes: number): string {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
