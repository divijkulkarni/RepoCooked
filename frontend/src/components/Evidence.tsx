import React from "react";
import type { Finding } from "../types/api";

export function safeText(value: string) {
  return value
    .split(/\r?\n/)
    .map((line) =>
      /(?:password|passwd|secret|credential|api[_-]?key|private[_-]?key|access[_-]?key|token|authorization|cookie)\b["']?\s*[:=]|bearer\s+\S|-----BEGIN|(?:gh[pousr]_|github_pat_|sk-|AKIA)[\w-]{8,}|[\w+/=_-]{32,}|:\/\/[^/\s]+:[^/\s]+@/i.test(
        line,
      )
        ? "[redacted]"
        : line,
    )
    .join("\n");
}
export function evidence(f: Finding, text: string) {
  if (
    /-----BEGIN|-----END/i.test(text) ||
    f.is_secret ||
    f.context_info?.snippet_redacted ||
    /private key/i.test(text)
  )
    return "Sensitive evidence withheld";
  return safeText(text);
}
function tokens(code: string) {
  return code
    .split(
      /(#[^\n]*|\/\/[^\n]*|".*?"|'.*?'|\b(?:def|function|class|if|else|import|from|return|for|const|let|var|async|await|try|except|true|false|None|True|False|null|\d+)\b|[\w.]+(?=\())/g,
    )
    .map((s, i) =>
      i % 2 ? (
        <span
          key={i}
          className={
            /^(#|\/\/)/.test(s)
              ? "comment"
              : /^["']/.test(s)
                ? "literal"
                : code.includes(s + "(")
                  ? "call"
                  : "keyword"
          }
        >
          {s}
        </span>
      ) : (
        s
      ),
    );
}
export function Source({ finding: f }: { finding: Finding }) {
  const box = React.useRef<HTMLPreElement>(null);
  React.useEffect(() => {
    const node = box.current;
    if (!node) return;
    function center() {
      const hit = node?.querySelector(".marked");
      if (node && hit)
        node.scrollTop +=
          hit.getBoundingClientRect().top -
          node.getBoundingClientRect().top -
          node.clientHeight / 2 +
          hit.clientHeight / 2;
    }
    center();
    const dialog = node.closest("dialog");
    if (dialog) {
      const observer = new MutationObserver(center);
      observer.observe(dialog, { attributes: true, attributeFilter: ["open"] });
      return () => observer.disconnect();
    }
  }, [f.id, f.code_snippet]);
  const value = evidence(f, f.code_snippet || "");
  if (!value || value === "Sensitive evidence withheld")
    return <p className="empty">{value || "No source snippet available."}</p>;
  return (
    <pre ref={box} className="source" tabIndex={0} aria-label="Source context">
      {value.split("\n").map((line, i) => {
        const match = line.match(/^\s*(\d+)\s*\|\s?(.*)$/);
        const n = match ? Number(match[1]) : undefined;
        return (
          <span
            className={
              n !== undefined &&
              n >= f.start_line &&
              n <= (f.end_line || f.start_line)
                ? "marked"
                : ""
            }
            key={i}
          >
            <span>{n}</span>
            <code>{tokens(match ? match[2] : line)}</code>
          </span>
        );
      })}
    </pre>
  );
}
