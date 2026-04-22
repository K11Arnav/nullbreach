import { useState, useEffect, useRef } from "react";

// ─── TYPES + MOCK DATA ───────────────────────────────────────────────────────

const SEV_COLOR = { 
  critical: "#EF4444", // Red 500
  high: "#F97316",     // Orange 500
  medium: "#FACC15",   // Yellow 400
  low: "#22C55E"       // Green 500
};

const STATUS_COLOR = { 
  running: "#EF4444", 
  triage: "#FACC15", 
  exploiting: "#F97316", 
  patching: "#3B82F6", 
  done: "#22C55E", 
  queued: "#71717A" 
};

const AGENT_COLORS = { 
  PF: "#71717A", 
  A1: "#06B6D4", 
  A2: "#EAB308", 
  A3: "#8B5CF6", 
  A4: "#F43F5E", 
  A5: "#10B981", 
  A6: "#F97316" 
};

const mockAgentEvents = [
  { id: "1", timestamp: "09:14:02", agent: "Pre-flight", agentCode: "PF", type: "info", message: "Repo validated", detail: "382 files · 47k LOC · no zip bombs · 0 symlink escapes" },
  { id: "2", timestamp: "09:14:03", agent: "Pre-flight", agentCode: "PF", type: "warn", message: "2 secrets redacted", detail: "AWS_SECRET_KEY in config/deploy.js · DB_PASSWORD in .env.example" },
  { id: "3", timestamp: "09:14:05", agent: "Context Builder", agentCode: "A1", type: "info", message: "Framework: Express 4.18.2 + Sequelize 6.32", detail: "Kicking off CVE fetch speculatively..." },
  { id: "4", timestamp: "09:14:07", agent: "Context Builder", agentCode: "A1", type: "info", message: "AST walk complete", detail: "14 routes · 6 auth-adjacent flows · 3 raw SQL sinks" },
  { id: "5", timestamp: "09:14:09", agent: "Threat Intel", agentCode: "A1", type: "finding", message: "CVE-2023-22129 matched", detail: "Sequelize 6.x SQL injection via raw queries · confidence: 0.87" },
  { id: "6", timestamp: "09:14:12", agent: "Vuln Analyst", agentCode: "A2", type: "info", message: "Semgrep: 4 findings · Bandit: 1 · CodeQL running async..." },
  { id: "7", timestamp: "09:14:18", agent: "Vuln Analyst", agentCode: "A2", type: "finding", message: "SQLi hypothesis: /api/users/search", detail: "req.query.name → Sequelize.query() · static: 0.91 · exploit: 0.78" },
  { id: "8", timestamp: "09:14:19", agent: "Vuln Analyst", agentCode: "A2", type: "finding", message: "Auth bypass: /admin/panel", detail: "JWT alg: none accepted · static: 0.95 · exploit: 0.82" },
  { id: "9", timestamp: "09:14:22", agent: "Vuln Analyst", agentCode: "A2", type: "info", message: "CodeQL merged", detail: "1 additional multi-file taint flow: login.js → db/queries.js" },
  { id: "10", timestamp: "09:14:24", agent: "Vuln Analyst", agentCode: "A2", type: "info", message: "Surfacing 3 findings for triage — awaiting human review" },
];

const mockFindings = [
  { id: "f1", hypothesis: "SQL injection via unsanitized query param in /api/users/search", severity: "critical", attackSurface: "/api/users/search?name=", staticConfidence: 0.91, exploitabilityConfidence: 0.78, dataFlowTrace: ["req.query.name (entry)", "searchController.js:47", "userService.search()", "Sequelize.query(raw) (sink)"], whyNotVulnerable: "Would not be exploitable if Sequelize parameterized queries were used. Current code uses template literal interpolation directly.", status: "pending" },
  { id: "f2", hypothesis: "JWT algorithm confusion — 'alg: none' accepted on /admin/panel", severity: "critical", attackSurface: "/admin/panel (Authorization header)", staticConfidence: 0.95, exploitabilityConfidence: 0.82, dataFlowTrace: ["Authorization: Bearer (entry)", "middleware/auth.js:23", "jwt.verify() — no algorithm whitelist (sink)"], whyNotVulnerable: "Only not exploitable if the JWT library is patched to reject 'none'. This version (jsonwebtoken 8.5.1) is not patched.", status: "pending" },
  { id: "f3", hypothesis: "IDOR on /api/orders/:id — no ownership check", severity: "high", attackSurface: "/api/orders/:id (GET)", staticConfidence: 0.84, exploitabilityConfidence: 0.61, dataFlowTrace: ["req.params.id (entry)", "orderController.js:88", "Order.findById() — no user_id filter (sink)"], whyNotVulnerable: "A rate limiter exists on this route. Reduces exploitability to enumeration attacks only — still a real finding but lower urgency.", status: "pending" },
];

const mockScans = [
  { id: "s1", repo: "acme-corp/backend-api", branch: "main", startedAt: "09:14:02", duration: "4m 12s", status: "triage", findings: { critical: 2, high: 1, medium: 0, low: 0 }, loopCycles: 0 },
  { id: "s2", repo: "acme-corp/auth-service", branch: "develop", startedAt: "Yesterday 14:32", duration: "6m 48s", status: "done", findings: { critical: 0, high: 2, medium: 3, low: 1 }, loopCycles: 3 },
  { id: "s3", repo: "acme-corp/payments-api", branch: "main", startedAt: "2 days ago", duration: "3m 20s", status: "done", findings: { critical: 1, high: 0, medium: 1, low: 2 }, loopCycles: 1 },
  { id: "s4", repo: "acme-corp/frontend", branch: "main", startedAt: "Queued", duration: "—", status: "queued", findings: { critical: 0, high: 0, medium: 0, low: 0 }, loopCycles: 0 },
];

const MOCK_DIFF = `--- a/src/controllers/userController.js
+++ b/src/controllers/userController.js
@@ -44,7 +44,7 @@ async function searchUsers(req, res) {
   const { name } = req.query;
-  const users = await sequelize.query(
-    \`SELECT * FROM users WHERE name LIKE '%\${name}%'\`
-  );
+  const users = await User.findAll({
+    where: { name: { [Op.like]: \`%\${name}%\` } }
+  });
   return res.json(users);
 }`;

const mockAuditLog = [
  { timestamp: "09:14:02", action: "Scan started", actor: "human", note: "Manual trigger" },
  { timestamp: "09:14:03", action: "Secrets redacted: 2 findings", actor: "system" },
  { timestamp: "09:14:24", action: "Triage surfaced: 3 findings", actor: "system" },
  { timestamp: "09:16:11", action: "All findings approved for remediation", actor: "human" },
  { timestamp: "09:17:04", action: "Patch generated — break_risk: 0.3", actor: "system" },
  { timestamp: "09:17:45", action: "Patch approved", actor: "human", note: "Reviewed diff, looks clean" },
  { timestamp: "09:18:10", action: "Regression suite passed (47/47)", actor: "system" },
  { timestamp: "09:18:14", action: "Exploit replay: confirmed patched", actor: "system" },
];

const COT_LINES = [
  "Analyzing taint trace: req.query.name → userService.search() → Sequelize.query()...",
  "Checking for parameterization... none found. Template literal interpolation confirmed.",
  "Cross-referencing CVE-2023-22129 pattern... framework version within affected range.",
  "Exploitability: endpoint is publicly accessible, no auth on /api/users/search.",
  "Why NOT vulnerable? Only if parameterized queries were used. They are not.",
  "Confidence: static=0.91, exploitability=0.78. Ranked critical.",
];

const PIPELINE_AGENTS = [
  { code: "PF", name: "Pre-flight", done: true },
  { code: "A1", name: "Context+Intel", done: true },
  { code: "A2", name: "Vuln Analyst", done: true },
  { code: "A3", name: "Strategy", done: false, active: true },
  { code: "A4", name: "Executor", done: false },
  { code: "A5", name: "Patch Gen", done: false },
  { code: "A6", name: "Validator", done: false },
];

// ─── SHARED ATOMS ────────────────────────────────────────────────────────────

function SevBadge({ label, color }) {
  return (
    <span style={{ 
      fontSize: "10px", 
      padding: "2px 8px", 
      borderRadius: "4px", 
      fontWeight: "600", 
      background: color + "10", 
      color: color, 
      border: `1px solid ${color}30`,
      textTransform: "uppercase",
      letterSpacing: "0.05em"
    }}>
      {label}
    </span>
  );
}

function ConfBar({ value, color, label }) {
  return (
    <div style={{ marginBottom: "12px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "6px" }}>
        <span style={{ fontSize: "11px", color: "#A1A1AA" }}>{label}</span>
        <span style={{ fontSize: "11px", color: color, fontWeight: "600" }}>{Math.round(value * 100)}%</span>
      </div>
      <div style={{ height: "4px", background: "#27272A", borderRadius: "100px" }}>
        <div style={{ 
          height: "100%", 
          width: `${value * 100}%`, 
          background: color, 
          borderRadius: "100px", 
          transition: "width 1s cubic-bezier(0.4, 0, 0.2, 1)",
          boxShadow: `0 0 8px ${color}40`
        }} />
      </div>
    </div>
  );
}

// ─── DASHBOARD ───────────────────────────────────────────────────────────────

function Dashboard({ onStartScan }) {
  const [repoInput, setRepoInput] = useState("");
  const [launching, setLaunching] = useState(false);

  const handleLaunch = () => {
    if (!repoInput.trim()) return;
    setLaunching(true);
    setTimeout(() => { setLaunching(false); onStartScan(); }, 900);
  };

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1000px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <header style={{ marginBottom: "40px" }}>
        <h1 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Security Overview</h1>
        <p style={{ fontSize: "14px", color: "#71717A" }}>Real-time autonomous vulnerability assessment and remediation.</p>
      </header>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "16px", marginBottom: "40px" }}>
        {[
          { label: "Completed Scans", value: 2 },
          { label: "Active Scans", value: 1, accent: "#EF4444" },
          { label: "Critical Findings", value: 3, accent: "#EF4444" },
          { label: "Avg Loop Cycles", value: "1.8" },
        ].map(s => (
          <div key={s.label} style={{ 
            background: "#09090B", 
            border: `1px solid ${s.accent ? s.accent + "30" : "#27272A"}`, 
            borderRadius: "8px", 
            padding: "20px",
            boxShadow: s.accent ? `${s.accent}05 0px 4px 20px` : "none"
          }}>
            <div style={{ fontSize: "11px", color: "#71717A", fontWeight: "500", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "8px" }}>{s.label}</div>
            <div style={{ fontSize: "28px", fontWeight: "600", color: s.accent || "#F4F4F5" }}>{s.value}</div>
          </div>
        ))}
      </div>

      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px", marginBottom: "40px" }}>
        <div style={{ display: "flex", gap: "12px", alignItems: "flex-end" }}>
          <div style={{ flex: 1 }}>
            <label style={{ fontSize: "12px", color: "#A1A1AA", display: "block", marginBottom: "8px" }}>Repository or Local Path</label>
            <input value={repoInput} onChange={e => setRepoInput(e.target.value)} onKeyDown={e => e.key === "Enter" && handleLaunch()}
              placeholder="e.g. org/repo or /path/to/archive.zip"
              style={{ 
                width: "100%", 
                background: "#000000", 
                border: "1px solid #27272A", 
                borderRadius: "6px", 
                padding: "10px 14px", 
                color: "#F4F4F5", 
                fontSize: "14px", 
                outline: "none",
                transition: "border-color 0.2s",
                ":focus": { borderColor: "#EF4444" }
              }} />
          </div>
          <button onClick={handleLaunch} disabled={!repoInput.trim() || launching}
            style={{ 
              background: launching ? "#27272A" : "#EF4444", 
              border: "none", 
              borderRadius: "6px", 
              padding: "10px 24px", 
              color: "#fff", 
              fontSize: "14px", 
              fontWeight: "600", 
              cursor: "pointer", 
              opacity: !repoInput.trim() ? 0.5 : 1,
              transition: "all 0.2s"
            }}>
            {launching ? "Starting..." : "Start Scan"}
          </button>
        </div>
        <div style={{ display: "flex", gap: "20px", marginTop: "16px" }}>
          {["Sandbox Mode", "Delta Scan", "Resume Latest"].map(f => (
            <label key={f} style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "12px", color: "#71717A", cursor: "pointer" }}>
              <input type="checkbox" style={{ accentColor: "#EF4444" }} defaultChecked={f === "Sandbox Mode"} />{f}
            </label>
          ))}
        </div>
      </div>

      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", overflow: "hidden" }}>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid #27272A", background: "#000000" }}>
              {["Repository", "Status", "Open Findings", "Cycles", "Duration"].map(h => (
                <th key={h} style={{ padding: "14px 20px", textAlign: "left", fontSize: "11px", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.05em", fontWeight: "500" }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {mockScans.map(scan => {
              const total = Object.values(scan.findings).reduce((a, b) => a + b, 0);
              return (
                <tr key={scan.id} onClick={() => scan.status === "triage" && onStartScan()} style={{ cursor: scan.status === "triage" ? "pointer" : "default", borderBottom: "1px solid #18181B" }}>
                  <td style={{ padding: "16px 20px" }}>
                    <div style={{ fontSize: "14px", color: "#F4F4F5", fontWeight: "500" }}>{scan.repo}</div>
                    <div style={{ fontSize: "12px", color: "#71717A" }}>{scan.branch}</div>
                  </td>
                  <td style={{ padding: "16px 20px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                      <div style={{ width: "6px", height: "6px", borderRadius: "50%", background: STATUS_COLOR[scan.status] }} />
                      <span style={{ fontSize: "12px", color: "#A1A1AA", textTransform: "capitalize" }}>{scan.status}</span>
                    </div>
                  </td>
                  <td style={{ padding: "16px 20px" }}>
                    <div style={{ display: "flex", gap: "6px" }}>
                      {Object.entries(scan.findings).filter(([, v]) => v > 0).map(([k, v]) => (
                        <SevBadge key={k} label={`${v} ${k[0]}`} color={SEV_COLOR[k]} />
                      ))}
                    </div>
                  </td>
                  <td style={{ padding: "16px 20px", fontSize: "13px", color: "#71717A" }}>{scan.loopCycles}</td>
                  <td style={{ padding: "16px 20px", fontSize: "13px", color: "#71717A" }}>{scan.duration}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ─── LIVE STREAM ─────────────────────────────────────────────────────────────

function LiveStream({ onTriageReady }) {
  const [count, setCount] = useState(0);
  const [cotLine, setCotLine] = useState(0);
  const [cotGo, setCotGo] = useState(false);
  const [done, setDone] = useState(false);
  const bottomRef = useRef(null);

  useEffect(() => {
    let i = 0;
    const t = setInterval(() => {
      if (i < mockAgentEvents.length) { setCount(i + 1); if (i === 6) setCotGo(true); i++; }
      else { clearInterval(t); setTimeout(() => setDone(true), 500); }
    }, 450);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!cotGo) return;
    let c = 0;
    const t = setInterval(() => {
      if (c < COT_LINES.length) { setCotLine(c + 1); c++; } else clearInterval(t);
    }, 400);
    return () => clearInterval(t);
  }, [cotGo]);

  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: "smooth" }); }, [count, cotLine]);

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1100px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "20px", marginBottom: "24px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "20px" }}>
            <span style={{ fontSize: "11px", fontWeight: "600", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.1em" }}>Orchestrator Pipeline</span>
            <span style={{ fontSize: "11px", color: "#EF4444", fontWeight: "600" }}>ACTIVE SCAN · PIPELINE BUSY</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {PIPELINE_AGENTS.map((a, i) => (
            <div key={a.code} style={{ flex: 1, display: "flex", alignItems: "center", gap: "8px" }}>
              <div style={{ 
                width: "100%", 
                height: "6px", 
                background: a.done ? "#22C55E" : a.active ? "#27272A" : "#18181B", 
                borderRadius: "100px",
                position: "relative",
                overflow: "hidden"
              }}>
                {a.active && <div className="loading-bar" style={{ position: "absolute", inset: 0, background: "#EF4444", animation: "loading 2s infinite" }} />}
              </div>
              {i === PIPELINE_AGENTS.length - 1 ? null : null}
            </div>
          ))}
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: "12px" }}>
          {PIPELINE_AGENTS.map(a => (
            <div key={a.code} style={{ width: "80px", textAlign: "center" }}>
              <div style={{ fontSize: "10px", fontWeight: "700", color: a.active ? "#EF4444" : "#71717A" }}>{a.code}</div>
              <div style={{ fontSize: "9px", color: "#3F3F46", marginTop: "2px" }}>{a.name}</div>
            </div>
          ))}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: "24px", alignItems: "start" }}>
        <div style={{ background: "#000000", border: "1px solid #27272A", borderRadius: "12px", display: "flex", flexDirection: "column", height: "65vh" }}>
          <div style={{ padding: "16px", borderBottom: "1px solid #27272A", display: "flex", justifyContent: "space-between" }}>
            <span style={{ fontSize: "11px", fontWeight: "600", color: "#71717A", textTransform: "uppercase" }}>Agent Events</span>
            <div style={{ display: "flex", gap: "4px" }}>
                <div style={{ width: "8px", height: "8px", borderRadius: "50%", background: "#EF4444" }} />
                <div style={{ width: "8px", height: "8px", borderRadius: "50%", background: "#EAB308" }} />
                <div style={{ width: "8px", height: "8px", borderRadius: "50%", background: "#22C55E" }} />
            </div>
          </div>
          <div style={{ flex: 1, overflowY: "auto", padding: "16px" }}>
            {mockAgentEvents.map((ev, i) => (
              <div key={ev.id} style={{ 
                display: "flex", 
                gap: "16px", 
                padding: "12px 0", 
                borderBottom: "1px solid #18181B", 
                opacity: i < count ? 1 : 0, 
                transform: i < count ? "none" : "translateY(10px)",
                transition: "all 0.4s cubic-bezier(0.4, 0, 0.2, 1)"
              }}>
                <span style={{ fontSize: "11px", color: "#3F3F46", minWidth: "55px", fontFamily: "JetBrains Mono" }}>{ev.timestamp}</span>
                <span style={{ fontSize: "10px", padding: "2px 6px", borderRadius: "4px", background: "#18181B", color: AGENT_COLORS[ev.agentCode], border: `1px solid #27272A`, fontWeight: "700", textAlign: "center", height: "fit-content" }}>{ev.agentCode}</span>
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: "13px", color: ev.type === "finding" ? "#FACC15" : ev.type === "warn" ? "#F97316" : "#F4F4F5", fontWeight: "500" }}>{ev.message}</div>
                  {ev.detail && <div style={{ fontSize: "12px", color: "#71717A", marginTop: "4px", lineHeight: "1.6" }}>{ev.detail}</div>}
                </div>
              </div>
            ))}
            {done && (
              <div style={{ 
                marginTop: "24px", 
                padding: "20px", 
                background: "#18181B", 
                border: "1px solid #22C55E30", 
                borderRadius: "8px",
                animation: "fadeUp 0.5s ease"
              }}>
                <div style={{ fontSize: "14px", color: "#22C55E", fontWeight: "600", marginBottom: "8px" }}>Triage Phase Ready</div>
                <p style={{ fontSize: "12px", color: "#A1A1AA", marginBottom: "16px" }}>3 high-confidence vulnerabilities discovered. Human validation required to escalate to exploit phase.</p>
                <button onClick={onTriageReady} style={{ background: "#22C55E", border: "none", borderRadius: "6px", padding: "8px 16px", color: "#fff", fontSize: "13px", fontWeight: "600", cursor: "pointer" }}>Open Triage Gate</button>
              </div>
            )}
            <div ref={bottomRef} />
          </div>
        </div>

        <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px", position: "sticky", top: "100px" }}>
          <div style={{ marginBottom: "20px" }}>
            <h3 style={{ fontSize: "12px", fontWeight: "600", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.1em", marginBottom: "12px" }}>Chain-of-Thought</h3>
            <div style={{ display: "flex", gap: "8px", alignItems: "center", fontSize: "11px", color: "#A1A1AA", background: "#000", padding: "6px 10px", borderRadius: "4px", border: "1px solid #27272A" }}>
                <span>A2 Analyst</span>
                <span style={{ color: "#3F3F46" }}>/</span>
                <span>Finding #f1</span>
            </div>
          </div>
          
          <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            {COT_LINES.slice(0, cotLine).map((line, i) => (
              <div key={i} style={{ 
                fontSize: "12px", 
                color: "#71717A", 
                lineHeight: "1.6", 
                paddingLeft: "12px", 
                borderLeft: "2px solid #27272A",
                animation: "fadeUp 0.3s ease"
              }}>
                {line}
              </div>
            ))}
          </div>

          {!cotGo && <div style={{ fontSize: "12px", color: "#3F3F46", fontStyle: "italic", marginTop: "20px" }}>Initializing deductive reasoning loop...</div>}
          
          {cotLine >= COT_LINES.length && cotLine > 0 && (
            <div style={{ marginTop: "32px", paddingTop: "24px", borderTop: "1px solid #27272A" }}>
              <ConfBar value={0.91} color="#EAB308" label="Static Code Confidence" />
              <ConfBar value={0.78} color="#EF4444" label="Probability of Exploit" />
            </div>
          )}
        </div>
      </div>
      <style>{`
        @keyframes loading {
          0% { left: -100%; width: 30%; }
          50% { left: 40%; width: 60%; }
          100% { left: 100%; width: 30%; }
        }
      `}</style>
    </div>
  );
}

// ─── TRIAGE GATE ─────────────────────────────────────────────────────────────

function FindingCard({ finding, index, onApprove, onDismiss, onContext }) {
  const [open, setOpen] = useState(index === 0);
  const [ctxInput, setCtxInput] = useState("");
  const [showCtx, setShowCtx] = useState(false);
  const [reEval, setReEval] = useState(null);
  const [evaling, setEvaling] = useState(false);
  const done = finding.status !== "pending";

  const submit = () => {
    if (!ctxInput.trim()) return;
    setEvaling(true);
    setTimeout(() => {
      setEvaling(false);
      setReEval({ text: "Analyst confirms: Rate limiters do not prevent bulk data leakage via IDOR. Vulnerability upheld. Fix required." });
      onContext(ctxInput);
    }, 1200);
  };

  return (
    <div style={{ 
      background: "#09090B", 
      border: `1px solid ${done ? (finding.status === "approved" ? "#22C55E30" : "#EF444420") : "#27272A"}`, 
      borderRadius: "12px", 
      marginBottom: "16px",
      overflow: "hidden",
      transition: "all 0.3s ease"
    }}>
      <div onClick={() => setOpen(!open)} style={{ display: "flex", alignItems: "center", gap: "16px", padding: "16px 20px", cursor: "pointer", background: open ? "#18181B40" : "transparent" }}>
        <SevBadge label={finding.severity} color={SEV_COLOR[finding.severity]} />
        <span style={{ fontSize: "14px", color: "#F4F4F5", flex: 1, fontWeight: "500" }}>{finding.hypothesis}</span>
        <span style={{ fontSize: "11px", color: "#71717A", fontFamily: "JetBrains Mono" }}>{finding.attackSurface}</span>
        {done && <span style={{ fontSize: "11px", color: finding.status === "approved" ? "#22C55E" : "#71717A" }}>{finding.status === "approved" ? "Approved" : "Dismissed"}</span>}
        <span style={{ color: "#3F3F46", fontSize: "18px", width: "20px", textAlign: "center" }}>{open ? "−" : "+"}</span>
      </div>

      {open && (
        <div style={{ padding: "0 20px 20px" }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "20px" }}>
            <div style={{ background: "#000", border: "1px solid #27272A", borderRadius: "8px", padding: "16px" }}>
              <ConfBar value={finding.staticConfidence} color="#EAB308" label="Analysis Depth" />
              <ConfBar value={finding.exploitabilityConfidence} color="#EF4444" label="Reachability" />
            </div>
            <div style={{ background: "#000", border: "1px solid #27272A", borderRadius: "8px", padding: "16px" }}>
              <div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "10px", fontWeight: "600" }}>Execution Path</div>
              {finding.dataFlowTrace.map((step, i) => (
                <div key={i} style={{ display: "flex", gap: "8px", marginBottom: "4px" }}>
                  <span style={{ fontSize: "11px", color: "#3F3F46" }}>{i + 1}.</span>
                  <span style={{ fontSize: "12px", color: i === finding.dataFlowTrace.length - 1 ? "#EF4444" : "#A1A1AA", fontFamily: "JetBrains Mono" }}>{step}</span>
                </div>
              ))}
            </div>
          </div>

          <div style={{ background: "#052e1620", border: "1px solid #16653440", borderRadius: "8px", padding: "16px", marginBottom: "20px" }}>
            <div style={{ fontSize: "11px", color: "#22C55E", fontWeight: "700", textTransform: "uppercase", marginBottom: "6px" }}>Negative Case Analysis</div>
            <p style={{ fontSize: "13px", color: "#22C55E", opacity: 0.8, lineHeight: "1.6" }}>{finding.whyNotVulnerable}</p>
          </div>

          {reEval && (
            <div style={{ 
              background: "#450a0a20", 
              border: "1px solid #991b1b40", 
              borderRadius: "8px", 
              padding: "16px", 
              marginBottom: "20px",
              animation: "fadeUp 0.3s ease" 
            }}>
              <div style={{ fontSize: "11px", color: "#EF4444", fontWeight: "700", textTransform: "uppercase", marginBottom: "6px" }}>Analyst Re-evaluation</div>
              <p style={{ fontSize: "13px", color: "#EF4444", opacity: 0.8, lineHeight: "1.6" }}>{reEval.text}</p>
            </div>
          )}

          {showCtx && !reEval && (
            <div style={{ marginBottom: "20px" }}>
              <textarea value={ctxInput} onChange={e => setCtxInput(e.target.value)} placeholder="Add context to influence the analyst's decision..." rows={3}
                style={{ width: "100%", background: "#000", border: "1px solid #27272A", borderRadius: "8px", padding: "12px", color: "#F4F4F5", fontSize: "13px", outline: "none", resize: "none" }} />
              <button onClick={submit} disabled={!ctxInput.trim() || evaling}
                style={{ marginTop: "10px", background: "#18181B", border: "1px solid #27272A", borderRadius: "6px", padding: "8px 16px", color: "#F4F4F5", fontSize: "12px", cursor: "pointer" }}>
                {evaling ? "Processing..." : "Submit Context"}
              </button>
            </div>
          )}

          {!done && !evaling && (
            <div style={{ display: "flex", gap: "10px" }}>
              <button onClick={onApprove} style={{ background: "#EF4444", border: "none", borderRadius: "6px", padding: "10px 20px", color: "#fff", fontSize: "13px", fontWeight: "600", cursor: "pointer" }}>Approve for Exploit</button>
              <button onClick={() => setShowCtx(!showCtx)} style={{ background: "#27272A", border: "none", borderRadius: "6px", padding: "10px 20px", color: "#F4F4F5", fontSize: "13px", fontWeight: "500", cursor: "pointer" }}>Add Context</button>
              <button onClick={onDismiss} style={{ background: "transparent", border: "1px solid #27272A", borderRadius: "6px", padding: "10px 20px", color: "#71717A", fontSize: "13px", cursor: "pointer" }}>Dismiss</button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function TriageGate({ onComplete }) {
  const [items, setItems] = useState(mockFindings);
  const allDone = items.every(f => f.status !== "pending");
  const approvedCount = items.filter(f => f.status === "approved").length;
  const update = (id, status) => setItems(prev => prev.map(f => f.id === id ? { ...f, status } : f));

  return (
    <div style={{ padding: "40px 24px", maxWidth: "900px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: "40px" }}>
        <div>
          <h2 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Review Findings</h2>
          <p style={{ fontSize: "14px", color: "#71717A" }}>Manual sign-off required before moving to the automated exploit phase.</p>
        </div>
        <div style={{ textAlign: "right" }}>
          <div style={{ fontSize: "28px", fontWeight: "600", color: "#EF4444" }}>{approvedCount}/{items.length}</div>
          <div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase" }}>Approved Items</div>
        </div>
      </div>

      {items.map((f, i) => (
        <FindingCard key={f.id} finding={f} index={i}
          onApprove={() => update(f.id, "approved")}
          onDismiss={() => update(f.id, "dismissed")}
          onContext={() => update(f.id, "context_provided")} />
      ))}

      {allDone && (
        <div style={{ 
          marginTop: "40px", 
          padding: "24px", 
          background: "#18181B", 
          borderRadius: "12px", 
          display: "flex", 
          justifyContent: "space-between", 
          alignItems: "center",
          border: "1px solid #EF444430"
        }}>
          <div>
            <div style={{ fontSize: "16px", color: "#F4F4F5", fontWeight: "600" }}>Ready for Remediation</div>
            <div style={{ fontSize: "14px", color: "#71717A", marginTop: "4px" }}>Exploits will be confirmed before patches are generated.</div>
          </div>
          <button onClick={onComplete} style={{ background: "#EF4444", border: "none", borderRadius: "6px", padding: "12px 28px", color: "#fff", fontSize: "14px", fontWeight: "700", cursor: "pointer" }}>
            Begin Exploit Phase
          </button>
        </div>
      )}
    </div>
  );
}

// ─── FINAL REPORT ─────────────────────────────────────────────────────────────

function DiffView({ diff }) {
  return (
    <div style={{ 
      background: "#000", 
      border: "1px solid #27272A", 
      borderRadius: "8px", 
      padding: "16px 0", 
      fontFamily: "JetBrains Mono, monospace", 
      fontSize: "12px", 
      overflowX: "auto",
      lineHeight: "1.6"
    }}>
      {diff.split("\n").map((line, i) => {
        const isAdd = line.startsWith("+") && !line.startsWith("+++");
        const isRemove = line.startsWith("-") && !line.startsWith("---");
        const bg = isAdd ? "#16653420" : isRemove ? "#991b1b20" : "transparent";
        const color = isAdd ? "#22C55E" : isRemove ? "#EF4444" : line.startsWith("@@") ? "#A855F7" : "#52525B";
        return (
          <div key={i} style={{ padding: "0 20px", background: bg, color, whiteSpace: "pre" }}>
            <span style={{ userSelect: "none", opacity: 0.3, width: "24px", display: "inline-block" }}>{isAdd ? "+" : isRemove ? "-" : " "}</span>
            {line.slice(1) || " "}
          </div>
        );
      })}
    </div>
  );
}

function FinalReport() {
  const [tab, setTab] = useState("summary");
  const tabs = ["summary", "findings", "remediation", "audit trace", "delta"];

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1000px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <div style={{ marginBottom: "40px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end" }}>
          <div>
            <h2 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Scan Report</h2>
            <div style={{ fontSize: "14px", color: "#71717A" }}>acme-corp/backend-api · April 22, 2024</div>
          </div>
          <div style={{ display: "flex", gap: "10px" }}>
            {["Exploit Confirmed", "Regressions Passed"].map(l => (
              <div key={l} style={{ background: "#18181B", border: "1px solid #22C55E40", borderRadius: "6px", padding: "6px 12px", fontSize: "11px", color: "#22C55E", fontWeight: "600" }}>
                ✓ {l}
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{ display: "flex", gap: "24px", borderBottom: "1px solid #27272A", marginBottom: "32px" }}>
        {tabs.map(t => (
          <button key={t} onClick={() => setTab(t)} style={{ 
            background: "none", 
            border: "none", 
            borderBottom: tab === t ? "2px solid #EF4444" : "2px solid transparent", 
            padding: "12px 10px", 
            cursor: "pointer", 
            fontSize: "13px", 
            fontWeight: tab === t ? "600" : "500",
            color: tab === t ? "#F4F4F5" : "#71717A",
            textTransform: "capitalize",
            transition: "all 0.2s"
          }}>{t}</button>
        ))}
      </div>

      {tab === "summary" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4,1fr)", gap: "16px", marginBottom: "32px" }}>
            {[["critical", 2], ["high", 1], ["medium", 0], ["low", 0]].map(([sev, count]) => (
              <div key={sev} style={{ background: "#09090B", border: `1px solid ${count > 0 ? SEV_COLOR[sev] + "30" : "#27272A"}`, borderRadius: "8px", padding: "20px" }}>
                <div style={{ fontSize: "11px", color: "#71717A", marginBottom: "10px", textTransform: "uppercase", fontWeight: "600" }}>{sev}</div>
                <div style={{ fontSize: "32px", fontWeight: "700", color: count > 0 ? SEV_COLOR[sev] : "#3F3F46" }}>{count}</div>
              </div>
            ))}
          </div>
          <div style={{ background: "#18181B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px" }}>
              <h3 style={{ fontSize: "14px", color: "#F4F4F5", marginBottom: "16px" }}>Sanitization Trace</h3>
              <div style={{ display: "grid", gap: "12px" }}>
                {["AWS_SECRET_KEY in config/deploy.js", "DB_PASSWORD in .env.example"].map((s, i) => (
                  <div key={i} style={{ display: "flex", gap: "12px", alignItems: "center" }}>
                    <div style={{ fontSize: "10px", color: "#EF4444", fontWeight: "700" }}>REDACTED</div>
                    <div style={{ fontSize: "13px", color: "#A1A1AA", fontFamily: "JetBrains Mono" }}>{s}</div>
                  </div>
                ))}
              </div>
          </div>
        </div>
      )}

      {tab === "findings" && mockFindings.map(f => (
        <div key={f.id} style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px", marginBottom: "16px" }}>
          <div style={{ display: "flex", gap: "12px", alignItems: "center", marginBottom: "12px" }}>
            <SevBadge label={f.severity} color={SEV_COLOR[f.severity]} />
            <span style={{ fontSize: "16px", color: "#F4F4F5", fontWeight: "600" }}>{f.hypothesis}</span>
          </div>
          <div style={{ display: "flex", gap: "24px", fontSize: "13px", color: "#71717A" }}>
            <span>Logic Confidence: <span style={{ color: "#EAB308" }}>{Math.round(f.staticConfidence * 100)}%</span></span>
            <span>Exploit Signal: <span style={{ color: "#EF4444" }}>{Math.round(f.exploitabilityConfidence * 100)}%</span></span>
          </div>
        </div>
      ))}

      {tab === "remediation" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          <div style={{ padding: "24px", background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", marginBottom: "24px" }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "40px" }}>
                <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Risk Assessment</div><div style={{ fontSize: "18px", color: "#22C55E", fontWeight: "600" }}>Low Impact</div></div>
                <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Target File</div><div style={{ fontSize: "14px", color: "#F4F4F5", fontFamily: "JetBrains Mono" }}>userController.js</div></div>
                <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Approval Time</div><div style={{ fontSize: "14px", color: "#A1A1AA" }}>09:17:45</div></div>
            </div>
          </div>
          <DiffView diff={MOCK_DIFF} />
        </div>
      )}

      {tab === "audit trace" && (
        <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", overflow: "hidden" }}>
          {mockAuditLog.map((e, i) => (
            <div key={i} style={{ display: "flex", gap: "20px", padding: "16px 24px", borderBottom: i < mockAuditLog.length - 1 ? "1px solid #18181B" : "none" }}>
              <span style={{ fontSize: "12px", color: "#3F3F46", minWidth: "60px", fontFamily: "JetBrains Mono" }}>{e.timestamp}</span>
              <span style={{ fontSize: "10px", height: "18px", padding: "2px 6px", borderRadius: "4px", background: e.actor === "human" ? "#1E1B4B" : "#18181B", color: e.actor === "human" ? "#818CF8" : "#71717A", fontWeight: "700" }}>{e.actor.toUpperCase()}</span>
              <div>
                <div style={{ fontSize: "14px", color: "#F4F4F5", fontWeight: "500" }}>{e.action}</div>
                {e.note && <div style={{ fontSize: "13px", color: "#71717A", marginTop: "4px" }}>{e.note}</div>}
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === "delta" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: "16px", marginBottom: "24px" }}>
            {[["Fixed Post-Patch", 1, "#22C55E"], ["New Regressions", 0, "#EF4444"], ["Unresolved", 2, "#FACC15"]].map(([l, v, c]) => (
              <div key={l} style={{ background: "#09090B", border: `1px solid ${v > 0 ? c + "30" : "#27272A"}`, borderRadius: "8px", padding: "20px" }}>
                <div style={{ fontSize: "11px", color: "#71717A", marginBottom: "10px", fontWeight: "600" }}>{l}</div>
                <div style={{ fontSize: "32px", fontWeight: "700", color: v > 0 ? c : "#3F3F46" }}>{v}</div>
              </div>
            ))}
          </div>
          <div style={{ fontSize: "13px", color: "#71717A", padding: "16px", background: "#18181B", border: "1px solid #27272A", borderRadius: "8px", textAlign: "center" }}>
            Comparative Baseline: <span style={{ color: "#F4F4F5", fontFamily: "JetBrains Mono" }}>build_v2.04.12</span>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── APP SHELL ─────────────────────────────────────────────────────────────

export default function App() {
  const [view, setView] = useState("dashboard");

  const NAV_ITEMS = [
    { id: "dashboard", label: "Dashboard" },
    { id: "stream", label: "Live Engine" },
    { id: "triage", label: "Findings" },
    { id: "report", label: "Reports" },
  ];

  return (
    <div style={{ minHeight: "100vh", background: "#000", fontFamily: "Inter, sans-serif", color: "#F4F4F5" }}>
      <style>{`
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: #000; }
        ::-webkit-scrollbar-thumb { background: #27272A; border-radius: 2px; }
        @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
      `}</style>

      <nav style={{ 
        display: "flex", 
        alignItems: "center", 
        justifyContent: "space-between", 
        padding: "0 32px", 
        height: "64px", 
        borderBottom: "1px solid #27272A", 
        background: "#000", 
        position: "sticky", 
        top: 0, 
        zIndex: 100,
        backdropFilter: "blur(12px)"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "32px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div style={{ width: "24px", height: "24px", background: "#EF4444", borderRadius: "4px", display: "flex", alignItems: "center", justifyItems: "center" }}>
                <div style={{ width: "12px", height: "12px", border: "2px solid #000", margin: "auto" }}></div>
            </div>
            <span style={{ fontSize: "16px", fontWeight: "700", color: "#fff", letterSpacing: "-0.02em" }}>NULLBREACH</span>
          </div>
          <div style={{ display: "flex", gap: "8px" }}>
            {NAV_ITEMS.map(item => (
              <button key={item.id} onClick={() => setView(item.id)} style={{ 
                background: view === item.id ? "#18181B" : "transparent", 
                border: "none", 
                cursor: "pointer", 
                fontSize: "13px", 
                fontWeight: "500",
                color: view === item.id ? "#fff" : "#71717A", 
                padding: "8px 16px",
                borderRadius: "6px",
                transition: "all 0.2s"
              }}>
                {item.label}
              </button>
            ))}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <div style={{ width: "6px", height: "6px", borderRadius: "50%", background: "#EF4444", animation: "pulse 2s infinite" }} />
            <span style={{ fontSize: "12px", color: "#71717A", fontWeight: "500" }}>System Online</span>
          </div>
        </div>
      </nav>

      <main style={{ minHeight: "calc(100vh - 64px)" }}>
        {view === "dashboard" && <Dashboard onStartScan={() => setView("stream")} />}
        {view === "stream" && <LiveStream onTriageReady={() => setView("triage")} />}
        {view === "triage" && <TriageGate onComplete={() => setView("report")} />}
        {view === "report" && <FinalReport />}
      </main>
      
      <style>{`
        @keyframes pulse {
          0% { opacity: 1; }
          50% { opacity: 0.4; }
          100% { opacity: 1; }
        }
      `}</style>
    </div>
  );
}
