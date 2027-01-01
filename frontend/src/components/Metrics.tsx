import React from "react";
export const levels = ["critical", "high", "medium", "low"] as const;
export function Distribution({
  counts,
  onPick,
}: {
  counts: Record<string, number>;
  onPick?: (s: string) => void;
}) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return (
    <div className="distribution">
      <h2>Severity distribution</h2>
      {total ? (
        <>
          <div className="spectrum" aria-hidden="true">
            {levels.map((s) =>
              counts[s] > 0 ? (
                <span
                  key={s}
                  className={s}
                  style={{ flexGrow: counts[s] }}
                  title={counts[s] + " " + s}
                />
              ) : null,
            )}
          </div>
          <div className="dist-key">
            {levels.map((s) => (
              <button
                key={s}
                className={s}
                disabled={!onPick}
                onClick={() => onPick?.(s)}
                title={
                  ((100 * (counts[s] || 0)) / total).toFixed(1) +
                  "% of findings"
                }
              >
                <i />
                {counts[s] || 0} {s}
              </button>
            ))}
          </div>
        </>
      ) : (
        <p className="dim mt-4">No findings to distribute</p>
      )}
    </div>
  );
}
export function Ring({ n, total }: { n: number; total: number }) {
  const count = Math.max(total, 1),
    step = 100 / count;
  return (
    <svg className="coverage-ring" viewBox="0 0 64 64" aria-hidden="true">
      {Array.from({ length: count }, (_, i) => (
        <circle
          key={i}
          cx="32"
          cy="32"
          r="27"
          fill="none"
          strokeWidth="7"
          pathLength="100"
          stroke={i < n ? "var(--accent)" : "#43434f"}
          strokeDasharray={Math.max(step - 2, step * 0.7) + " 100"}
          transform={"rotate(" + (-86 + (i * 360) / count) + " 32 32)"}
        />
      ))}
    </svg>
  );
}
