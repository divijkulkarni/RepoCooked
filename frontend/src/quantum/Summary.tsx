import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Atom, ArrowRight } from "lucide-react";
import { request } from "../lib/api";

export interface Run {
  scan_id: string;
  name: string;
  branch: string;
  created_at: string;
  summary: {
    score: number | null;
    total: number;
    counts: Record<string, number>;
    algorithms: Record<string, number>;
    inventory_limit_reached?: boolean;
    attempted?: number;
    fully_analyzed?: number;
    not_checked?: number;
    gap_reasons?: Record<string, number>;
    skipped_reasons?: Record<string, number>;
    evidence_confidence?: string;
    unscored_reasons?: string[];
    checked: number;
    eligible: number;
    unsupported: number;
    skipped: number;
    partial: number;
    limited: boolean;
    reused: number;
    verified: boolean | null;
    removed: number;
    version: string;
    penalties: Record<string, number>;
    agility: string;
    references: Record<string, string>;
    limitations: string[];
    transition_files: number;
    dependency_coverage: string;
  };
}
export function QuantumSummary() {
  const [message, setMessage] = useState("Loading latest inventory…");
  useEffect(() => {
    const controller = new AbortController();
    request<Run[]>("/api/quantum?limit=1", { signal: controller.signal })
      .then(([run]) => {
        if (!controller.signal.aborted)
          setMessage(
            run
              ? [
                  run.name,
                  run.summary.total + " observations",
                  run.summary.score === null
                    ? "Unscored"
                    : run.summary.score + "/100 readiness",
                ].join(" · ")
              : "Start a separate cryptographic inventory",
          );
      })
      .catch(() => {
        if (!controller.signal.aborted) setMessage("Inventory unavailable");
      });
    return () => controller.abort();
  }, []);
  return (
    <Link
      to="/quantum/overview"
      className="panel flex items-center gap-3 p-4 flex-wrap text-sm"
    >
      <Atom size={18} className="text-indigo-300" />
      <strong>Quantum Readiness</strong>
      <span className="text-slate-400 break-all">{message}</span>
      <ArrowRight className="ml-auto" size={15} />
    </Link>
  );
}
