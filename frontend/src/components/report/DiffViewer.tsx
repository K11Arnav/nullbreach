import { parseDiff, DiffFile, DiffLine } from "../../lib/parseDiff";
import React from "react";

interface DiffViewerProps {
  unifiedDiff: string;
  breakRisk: number;
  breakRiskReason: string;
  affectedFiles: string[];
  requiresReview: boolean;
  testSuggestion: string;
  onApprove: () => void;
  onReject: () => void;
}

// 2a — Strip clone paths from display
function cleanFilePath(path: string): string {
  // Remove /tmp/nullbreach_clones/<hash>/ prefix
  const clonePattern = /^\/tmp\/nullbreach_clones\/[^/]+\//;
  path = path.replace(clonePattern, '');
  // Remove leading a/ or b/ from diff headers
  path = path.replace(/^[ab]\//, '');
  return path;
}

// 2b — Add a plain-English explanation above the diff
function DiffSummary({ diff }: { diff: string }) {
  const lines = diff.split('\n');
  const removed = lines.filter(l => l.startsWith('-') && !l.startsWith('---'));
  const added   = lines.filter(l => l.startsWith('+') && !l.startsWith('+++'));

  // Detect what kind of change this is
  const removedJoined = removed.join(' ').toLowerCase();
  const addedJoined   = added.join(' ').toLowerCase();

  let changeType = "Code modification";
  let changeIcon = "✏️";

  if (removed.length === 0 && added.length > 0) {
    changeType = "New code added"; changeIcon = "➕";
  } else if (removed.length > 0 && added.length === 0) {
    changeType = "Code removed"; changeIcon = "🗑️";
  } else if (removedJoined.includes('todo') || removedJoined.includes('fixme')) {
    changeType = "⚠️ WARNING: Only a comment was changed — not actual code";
    changeIcon = "⚠️";
  } else if (
    removedJoined.includes('query(') || removedJoined.includes('execute(') ||
    addedJoined.includes('query(') || addedJoined.includes('execute(')
  ) {
    changeType = "Query parameterization fix"; changeIcon = "🔒";
  } else if (
    removedJoined.includes('secret') || removedJoined.includes('password') ||
    addedJoined.includes('environ') || addedJoined.includes('getenv')
  ) {
    changeType = "Secret moved to environment variable"; changeIcon = "🔑";
  } else if (addedJoined.includes('algorithms=') || addedJoined.includes('verify')) {
    changeType = "JWT algorithm enforcement added"; changeIcon = "🔒";
  }

  const isCommentOnlyChange =
    removed.length > 0 && 
    removed.every(l => l.trim().startsWith('-#') || l.trim().startsWith('-//') || l.trim() === '-') &&
    added.every(l => l.trim().startsWith('+#') || l.trim().startsWith('+//') || l.trim() === '+');

  return (
    <div style={{
      padding: "12px 16px",
      background: isCommentOnlyChange ? "#1a0808" : "#081408",
      border: `1px solid ${isCommentOnlyChange ? "#f8717140" : "#4ade8030"}`,
      borderRadius: "6px 6px 0 0",
      marginBottom: 0,
    }}>
      <div style={{
        fontSize: 13, fontWeight: 600,
        color: isCommentOnlyChange ? "#f87171" : "#c4d4e0",
        marginBottom: 6,
      }}>
        {changeIcon} {changeType}
      </div>
      <div style={{
        display: "flex", gap: 16, fontSize: 11,
        color: "#4a6a80", fontFamily: "IBM Plex Mono, monospace",
      }}>
        <span style={{ color: "#f87171" }}>
          -{removed.length} line{removed.length !== 1 ? "s" : ""} removed
        </span>
        <span style={{ color: "#4ade80" }}>
          +{added.length} line{added.length !== 1 ? "s" : ""} added
        </span>
      </div>
      {isCommentOnlyChange && (
        <div style={{
          marginTop: 8, fontSize: 11,
          color: "#f87171", lineHeight: 1.5,
        }}>
          ⚠️ This patch only changes a comment, not actual code.
          The vulnerability is NOT fixed. Reject this patch and re-run Agent 5.
        </div>
      )}
    </div>
  );
}

function BreakRiskBar({ value }: { value: number }) {
  const color = value < 0.4 ? "#4ade80" : value < 0.7 ? "#facc15" : "#f87171";
  const label = value < 0.4 ? "LOW" : value < 0.7 ? "MEDIUM" : "HIGH";
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ flex: 1, height: 4, background: "#0a1018", borderRadius: 2 }}>
        <div style={{
          height: "100%", width: `${value * 100}%`,
          background: color, borderRadius: 2,
          transition: "width 0.6s ease",
        }} />
      </div>
      <span style={{ fontSize: 11, color, fontWeight: 600, minWidth: 60 }}>
        {(value * 100).toFixed(0)}% — {label}
      </span>
    </div>
  );
}

export default function DiffViewer({
  unifiedDiff, breakRisk, breakRiskReason,
  affectedFiles, requiresReview, testSuggestion,
  onApprove, onReject,
}: DiffViewerProps) {
  const files = parseDiff(unifiedDiff);
  const isHighRisk = breakRisk > 0.7;

  return (
    <div style={{
      background: "#0a0c0f",
      border: `1px solid ${isHighRisk ? "#f8717140" : "#111820"}`,
      borderRadius: 8,
      overflow: "hidden",
      fontFamily: "'IBM Plex Mono', monospace",
    }}>

      {/* Header */}
      <div style={{
        padding: "14px 18px",
        borderBottom: "1px solid #111820",
        background: "#080a0d",
        display: "flex", alignItems: "center", justifyContent: "space-between",
      }}>
        <div>
          <div style={{ fontSize: 10, color: "#2a4a60", letterSpacing: 2, textTransform: "uppercase", marginBottom: 4 }}>
            Agent 5 · Patch Ready
          </div>
          <div style={{ fontSize: 13, color: "#c4d4e0", fontWeight: 500 }}>
            {affectedFiles.length} file{affectedFiles.length !== 1 ? "s" : ""} modified
          </div>
        </div>
        {requiresReview && (
          <span style={{
            fontSize: 10, padding: "3px 8px", borderRadius: 3,
            background: "#2b1a0a", border: "1px solid #f8711740",
            color: "#fb923c", fontWeight: 600, letterSpacing: 1,
          }}>
            ⚠ REVIEW REQUIRED
          </span>
        )}
      </div>

      {/* Break risk */}
      <div style={{ padding: "12px 18px", borderBottom: "1px solid #0d1520", background: "#080c10" }}>
        <div style={{ fontSize: 10, color: "#2a4a60", letterSpacing: 1, textTransform: "uppercase", marginBottom: 6 }}>
          Break Risk
        </div>
        <BreakRiskBar value={breakRisk} />
        <div style={{ fontSize: 11, color: "#2a4a60", marginTop: 6, lineHeight: 1.5 }}>
          {breakRiskReason}
        </div>
      </div>

      <DiffSummary diff={unifiedDiff} />

      {/* Diff per file */}
      {files.map((file, fi) => (
        <div key={fi} style={{ borderBottom: "1px solid #0d1520" }}>
          {/* 2d — Show clean file path in diff header */}
          <div style={{
            padding: "8px 16px",
            background: "#0a1018",
            fontSize: 12, color: "#38bdf8",
            borderBottom: "1px solid #0d1520",
            fontFamily: "IBM Plex Mono, monospace",
            display: "flex", alignItems: "center", gap: 8,
          }}>
            <span style={{ color: "#1a3040" }}>📄</span>
            {/* Use cleanFilePath to strip clone directory prefix */}
            <span>{cleanFilePath(file.newPath !== "/dev/null" ? file.newPath : file.oldPath)}</span>
            {file.oldPath === "/dev/null" && (
              <span style={{ fontSize: 10, color: "#4ade80", marginLeft: 4 }}>(new file)</span>
            )}
            {file.newPath === "/dev/null" && (
              <span style={{ fontSize: 10, color: "#f87171", marginLeft: 4 }}>(deleted)</span>
            )}
          </div>

          {/* Hunks */}
          {file.hunks.map((hunk, hi) => (
            <div key={hi}>
              {/* Hunk header */}
              <div style={{
                padding: "4px 18px",
                background: "#0a0f1a",
                fontSize: 10, color: "#a78bfa",
                fontFamily: "inherit",
              }}>
                {hunk.header}
              </div>

              {/* 2c — Lines */}
              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <tbody>
                    {hunk.lines.map((line, li) => (
                      <tr key={li} style={{
                        background: line.type === "added"   ? "#0a2010" :
                                    line.type === "removed" ? "#200808" : "transparent",
                      }}>
                        {/* Old line number */}
                        <td style={{
                          padding: "2px 12px 2px 8px",
                          fontSize: 11, color: "#1a3040",
                          textAlign: "right", userSelect: "none",
                          minWidth: 44, width: 44,
                          borderRight: "1px solid #0d1520",
                          fontFamily: "IBM Plex Mono, monospace",
                          verticalAlign: "top",
                        }}>
                          {line.lineNumberOld ?? ""}
                        </td>
                        {/* New line number */}
                        <td style={{
                          padding: "2px 12px 2px 8px",
                          fontSize: 11, color: "#1a3040",
                          textAlign: "right", userSelect: "none",
                          minWidth: 44, width: 44,
                          borderRight: "1px solid #0d1520",
                          fontFamily: "IBM Plex Mono, monospace",
                          verticalAlign: "top",
                        }}>
                          {line.lineNumberNew ?? ""}
                        </td>
                        {/* +/- prefix */}
                        <td style={{
                          padding: "2px 8px",
                          fontSize: 13,
                          color: line.type === "added"   ? "#4ade80" :
                                 line.type === "removed" ? "#f87171" : "#1a3040",
                          fontWeight: 700,
                          userSelect: "none",
                          width: 20, minWidth: 20,
                          fontFamily: "IBM Plex Mono, monospace",
                          verticalAlign: "top",
                        }}>
                          {line.type === "added" ? "+" : line.type === "removed" ? "−" : " "}
                        </td>
                        {/* Code content */}
                        <td style={{
                          padding: "2px 8px 2px 4px",
                          fontSize: 12, lineHeight: "1.7",
                          color: line.type === "added"   ? "#86efac" :
                                 line.type === "removed" ? "#fca5a5" : "#4a6a80",
                          whiteSpace: "pre",
                          fontFamily: "IBM Plex Mono, monospace",
                          width: "100%",
                        }}>
                          {line.content}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      ))}

      {/* Test suggestion */}
      <div style={{
        padding: "12px 18px",
        background: "#080e08", borderTop: "1px solid #0d1520",
        borderBottom: "1px solid #0d1520",
      }}>
        <div style={{ fontSize: 10, color: "#1a4020", letterSpacing: 1, textTransform: "uppercase", marginBottom: 4 }}>
          Test Suggestion
        </div>
        <div style={{ fontSize: 11, color: "#2a5a2a", lineHeight: 1.6 }}>
          {testSuggestion}
        </div>
      </div>

      {/* Approval buttons */}
      <div style={{
        padding: "14px 18px",
        background: "#080a0d",
        display: "flex", alignItems: "center", gap: 10,
      }}>
        <button
          onClick={onApprove}
          style={{
            background: "#38a169", border: "none", borderRadius: 5,
            padding: "9px 22px", color: "#fff",
            fontFamily: "inherit", fontSize: 12, fontWeight: 500,
            cursor: "pointer", letterSpacing: 0.5,
          }}>
          ✓ Approve &amp; Apply Patch
        </button>
        <button
          onClick={onReject}
          style={{
            background: "transparent",
            border: "1px solid #2a1818", borderRadius: 5,
            padding: "9px 18px", color: "#6a3030",
            fontFamily: "inherit", fontSize: 12,
            cursor: "pointer",
          }}>
          ✗ Reject
        </button>
        {isHighRisk && (
          <span style={{ fontSize: 11, color: "#f87171", marginLeft: 8 }}>
            ⚠ High break risk — review carefully before approving
          </span>
        )}
      </div>
    </div>
  );
}
