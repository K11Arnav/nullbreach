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

  const handleLaunch = async () => {
    if (!repoInput.trim()) return;
    setLaunching(true);
    
    try {
      const res = await fetch("http://localhost:8000/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo_path: repoInput, max_loops: 5, sandbox: true })
      });
      const data = await res.json();
      setLaunching(false);
      onStartScan(data.scan_id, repoInput);
    } catch (e) {
      console.error("Scan failed to launch", e);
      setLaunching(false);
      alert("Failed to connect to backend. Make sure it is running on port 8000.");
    }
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

function LiveStream({ scanId, repoPath, onTriageReady }) {
  const [events, setEvents] = useState([]);
  const [activeAgents, setActiveAgents] = useState(PIPELINE_AGENTS.map(a => ({ ...a, done: false, active: false })));
  const [cotLines, setCotLines] = useState([]);
  const [done, setDone] = useState(false);
  const bottomRef = useRef(null);

  useEffect(() => {
    if (!scanId) return;

    const eventSource = new EventSource(`http://localhost:8000/scan/${scanId}/events`);
    
    eventSource.onmessage = (event) => {
      const parsed = JSON.parse(event.data);
      if (parsed.type === "agent_event") {
        const ev = parsed.data;
        setEvents(prev => [...prev, { ...ev, id: Math.random().toString(36) }]);
        
        // Update pipeline state
        setActiveAgents(prev => prev.map(a => {
          if (a.code === ev.agentCode) return { ...a, active: true, done: false };
          // If a later agent is active, assume previous ones are done
          const agentOrder = ["PF", "A1", "A2", "A3", "A4", "A5", "A6"];
          const currentIdx = agentOrder.indexOf(ev.agentCode);
          const thisIdx = agentOrder.indexOf(a.code);
          
          if (thisIdx < currentIdx) return { ...a, done: true, active: false };
          if (thisIdx > currentIdx) return { ...a, done: false, active: false };
          return a;
        }));

        if (ev.type === "finding") {
            setCotLines(prev => [...prev, `Thinking: Found potential vulnerability... ${ev.message}`]);
        }
      } else if (parsed.type === "scan_completed") {
        setDone(true);
        eventSource.close();
      } else if (parsed.type === "scan_failed") {
        setEvents(prev => [...prev, { id: "err", timestamp: "--:--", agent: "System", agentCode: "ERR", type: "error", message: "Scan failed", detail: parsed.data.error }]);
        eventSource.close();
      }
    };

    eventSource.onerror = () => {
      eventSource.close();
    };

    return () => eventSource.close();
  }, [scanId]);

  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: "smooth" }); }, [events, cotLines]);

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1100px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <div style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "20px", marginBottom: "24px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "20px" }}>
            <span style={{ fontSize: "11px", fontWeight: "600", color: "#71717A", textTransform: "uppercase", letterSpacing: "0.1em" }}>Orchestrator Pipeline</span>
            <span style={{ fontSize: "11px", color: "#EF4444", fontWeight: "600" }}>ACTIVE SCAN · PIPELINE BUSY</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {activeAgents.map((a, i) => (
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
            </div>
          ))}
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: "12px" }}>
          {activeAgents.map(a => (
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
            {events.map((ev, i) => (
              <div key={ev.id} style={{ 
                display: "flex", 
                gap: "16px", 
                padding: "12px 0", 
                borderBottom: "1px solid #18181B", 
                animation: "fadeUp 0.4s cubic-bezier(0.4, 0, 0.2, 1)"
              }}>
                <span style={{ fontSize: "11px", color: "#3F3F46", minWidth: "55px", fontFamily: "JetBrains Mono" }}>{ev.timestamp}</span>
                <span style={{ fontSize: "10px", padding: "2px 6px", borderRadius: "4px", background: "#18181B", color: AGENT_COLORS[ev.agentCode] || "#71717A", border: `1px solid #27272A`, fontWeight: "700", textAlign: "center", height: "fit-content" }}>{ev.agentCode}</span>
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
                <div style={{ fontSize: "14px", color: "#22C55E", fontWeight: "600", marginBottom: "8px" }}>Scan Complete</div>
                <p style={{ fontSize: "12px", color: "#A1A1AA", marginBottom: "16px" }}>The autonomous pipeline has finished the assessment. You can now review the findings.</p>
                <button onClick={onTriageReady} style={{ background: "#22C55E", border: "none", borderRadius: "6px", padding: "8px 16px", color: "#fff", fontSize: "13px", fontWeight: "600", cursor: "pointer" }}>View Results</button>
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
                <span>Active Reasoning</span>
            </div>
          </div>
          
          <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            {cotLines.map((line, i) => (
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

          {cotLines.length === 0 && <div style={{ fontSize: "12px", color: "#3F3F46", fontStyle: "italic", marginTop: "20px" }}>Monitoring reasoning loop...</div>}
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

function FindingCard({ scanId, finding, index, onDecision }) {
  const [open, setOpen] = useState(index === 0);
  const [ctxInput, setCtxInput] = useState("");
  const [showCtx, setShowCtx] = useState(false);
  const [reEval, setReEval] = useState(null);
  const [evaling, setEvaling] = useState(false);
  const [status, setStatus] = useState(finding.user_decision || "pending");
  const done = status !== "pending";

  const handleDecision = async (decision) => {
    setEvaling(true);
    try {
      await fetch(`http://localhost:8000/scan/${scanId}/finding/${finding.hypothesis_id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: decision, context: ctxInput })
      });
      setStatus(decision);
      onDecision(finding.hypothesis_id, decision);
    } catch (e) {
      console.error("Decision failed", e);
    }
    setEvaling(false);
  };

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
        <SevBadge label={finding.severity} color={SEV_COLOR[finding.severity?.toLowerCase()] || "#71717A"} />
        <span style={{ fontSize: "14px", color: "#F4F4F5", flex: 1, fontWeight: "500" }}>{finding.hypothesis_id}</span>
        <span style={{ fontSize: "11px", color: "#71717A", fontFamily: "JetBrains Mono" }}>{finding.attack_surface}</span>
        {done && <span style={{ fontSize: "11px", color: status === "exploit" ? "#22C55E" : "#71717A" }}>{status === "exploit" ? "Approved" : "Dismissed"}</span>}
        <span style={{ color: "#3F3F46", fontSize: "18px", width: "20px", textAlign: "center" }}>{open ? "−" : "+"}</span>
      </div>

      {open && (
        <div style={{ padding: "0 20px 20px" }}>
          <div style={{ marginBottom: "16px", fontSize: "13px", color: "#A1A1AA", lineHeight: "1.6" }}>{finding.summary}</div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginBottom: "20px" }}>
            <div style={{ background: "#000", border: "1px solid #27272A", borderRadius: "8px", padding: "16px" }}>
              <ConfBar value={finding.confidence?.static_confidence || 0} color="#EAB308" label="Analysis Depth" />
              <ConfBar value={finding.confidence?.exploitability_confidence || 0} color="#EF4444" label="Reachability" />
            </div>
          </div>

          {!done && !evaling && (
            <div style={{ display: "flex", gap: "10px" }}>
              <button onClick={() => handleDecision("exploit")} style={{ background: "#EF4444", border: "none", borderRadius: "6px", padding: "10px 20px", color: "#fff", fontSize: "13px", fontWeight: "600", cursor: "pointer" }}>Approve for Exploit</button>
              <button onClick={() => setShowCtx(!showCtx)} style={{ background: "#27272A", border: "none", borderRadius: "6px", padding: "10px 20px", color: "#F4F4F5", fontSize: "13px", fontWeight: "500", cursor: "pointer" }}>Add Context</button>
              <button onClick={() => handleDecision("skip")} style={{ background: "transparent", border: "1px solid #27272A", borderRadius: "6px", padding: "10px 20px", color: "#71717A", fontSize: "13px", cursor: "pointer" }}>Dismiss</button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function TriageGate({ scanId, onComplete }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchFindings = async () => {
      try {
        const res = await fetch(`http://localhost:8000/scan/${scanId}/findings`);
        const data = await res.json();
        setItems(data.findings || []);
      } catch (e) {
        console.error("Failed to fetch findings", e);
      }
      setLoading(false);
    };
    if (scanId) fetchFindings();
  }, [scanId]);

  const allDone = items.every(f => f.user_decision && f.user_decision !== "pending");
  const approvedCount = items.filter(f => f.user_decision === "exploit").length;

  const handleDecision = (id, decision) => {
    setItems(prev => prev.map(f => f.hypothesis_id === id ? { ...f, user_decision: decision } : f));
  };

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

      {loading ? (
        <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46" }}>Fetching findings from orchestrator...</div>
      ) : (
        items.map((f, i) => (
          <FindingCard key={f.hypothesis_id || i} scanId={scanId} finding={f} index={i}
            onDecision={handleDecision} />
        ))
      )}

      {items.length === 0 && !loading && (
        <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46", background: "#09090B", border: "1px dashed #27272A", borderRadius: "12px" }}>
          No findings available yet. The pipeline may still be in the analysis phase.
        </div>
      )}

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

function FinalReport({ scanId }) {
  const [tab, setTab] = useState("summary");
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const tabs = ["summary", "findings", "remediation", "audit trace", "delta"];

  useEffect(() => {
    const fetchReport = async () => {
      try {
        const res = await fetch(`http://localhost:8000/scan/${scanId}/report`);
        const data = await res.json();
        setReport(data);
      } catch (e) {
        console.error("Failed to fetch report", e);
      }
      setLoading(false);
    };
    if (scanId) fetchReport();
  }, [scanId]);

  if (loading) return <div style={{ padding: "100px", textAlign: "center", color: "#3F3F46" }}>Compiling final audit report...</div>;
  if (!report) return <div style={{ padding: "100px", textAlign: "center", color: "#EF4444" }}>No report data found for this session.</div>;

  const { summary, findings, patches, audit_log } = report;

  return (
    <div style={{ padding: "40px 24px", maxWidth: "1000px", margin: "0 auto", animation: "fadeUp 0.5s ease" }}>
      <div style={{ marginBottom: "40px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end" }}>
          <div>
            <h2 style={{ fontSize: "24px", fontWeight: "600", color: "#F4F4F5", marginBottom: "8px" }}>Scan Report</h2>
            <div style={{ fontSize: "14px", color: "#71717A" }}>{scanId} · {new Date().toLocaleDateString()}</div>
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
            {[["critical", summary.critical], ["high", summary.high], ["medium", summary.medium], ["low", summary.low]].map(([sev, count]) => (
              <div key={sev} style={{ background: "#09090B", border: `1px solid ${count > 0 ? SEV_COLOR[sev] + "30" : "#27272A"}`, borderRadius: "8px", padding: "20px" }}>
                <div style={{ fontSize: "11px", color: "#71717A", marginBottom: "10px", textTransform: "uppercase", fontWeight: "600" }}>{sev}</div>
                <div style={{ fontSize: "32px", fontWeight: "700", color: count > 0 ? SEV_COLOR[sev] : "#3F3F46" }}>{count}</div>
              </div>
            ))}
          </div>
          <div style={{ background: "#18181B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px" }}>
              <h3 style={{ fontSize: "14px", color: "#F4F4F5", marginBottom: "16px" }}>Sanitization Trace</h3>
              <div style={{ display: "flex", gap: "12px", alignItems: "center" }}>
                  <div style={{ fontSize: "10px", color: "#22C55E", fontWeight: "700" }}>CLEAN</div>
                  <div style={{ fontSize: "13px", color: "#A1A1AA", fontFamily: "JetBrains Mono" }}>{summary.redacted_count} secrets redacted during pre-flight.</div>
              </div>
          </div>
        </div>
      )}

      {tab === "findings" && findings.map((f, i) => (
        <div key={f.hypothesis_id || i} style={{ background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", padding: "24px", marginBottom: "16px" }}>
          <div style={{ display: "flex", gap: "12px", alignItems: "center", marginBottom: "12px" }}>
            <SevBadge label={f.severity} color={SEV_COLOR[f.severity?.toLowerCase()]} />
            <span style={{ fontSize: "16px", color: "#F4F4F5", fontWeight: "600" }}>{f.hypothesis_id}</span>
          </div>
          <div style={{ fontSize: "14px", color: "#A1A1AA", marginBottom: "16px" }}>{f.summary}</div>
          <div style={{ display: "flex", gap: "24px", fontSize: "13px", color: "#71717A" }}>
            <span>Logic Confidence: <span style={{ color: "#EAB308" }}>{Math.round((f.confidence?.static_confidence || 0) * 100)}%</span></span>
            <span>Exploit Signal: <span style={{ color: "#EF4444" }}>{Math.round((f.confidence?.exploitability_confidence || 0) * 100)}%</span></span>
          </div>
        </div>
      ))}

      {tab === "remediation" && (
        <div style={{ animation: "fadeUp 0.3s ease" }}>
          {patches.length > 0 ? patches.map((p, i) => (
            <div key={i} style={{ marginBottom: "24px" }}>
              <div style={{ padding: "24px", background: "#09090B", border: "1px solid #27272A", borderRadius: "12px", borderBottom: "none", borderBottomLeftRadius: 0, borderBottomRightRadius: 0 }}>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "40px" }}>
                    <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Break Risk</div><div style={{ fontSize: "18px", color: p.break_risk === "low" ? "#22C55E" : "#EAB308", fontWeight: "600" }}>{p.break_risk.toUpperCase()}</div></div>
                    <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Target File</div><div style={{ fontSize: "14px", color: "#F4F4F5", fontFamily: "JetBrains Mono" }}>{p.file_path}</div></div>
                    <div><div style={{ fontSize: "11px", color: "#71717A", textTransform: "uppercase", marginBottom: "6px" }}>Status</div><div style={{ fontSize: "14px", color: "#22C55E" }}>Applied</div></div>
                </div>
              </div>
              <DiffView diff={p.diff} />
            </div>
          )) : (
            <div style={{ textAlign: "center", padding: "40px", color: "#3F3F46", background: "#09090B", border: "1px dashed #27272A", borderRadius: "12px" }}>
              No remediation patches were required or generated.
            </div>
          )}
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
  const [currentScan, setCurrentScan] = useState({ id: null, path: "" });

  const NAV_ITEMS = [
    { id: "dashboard", label: "Dashboard" },
    { id: "stream", label: "Live Engine" },
    { id: "triage", label: "Findings" },
    { id: "report", label: "Reports" },
  ];

  const handleStartScan = (id, path) => {
    setCurrentScan({ id, path });
    setView("stream");
  };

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
        {view === "dashboard" && <Dashboard onStartScan={handleStartScan} />}
        {view === "stream" && <LiveStream scanId={currentScan.id} repoPath={currentScan.path} onTriageReady={() => setView("triage")} />}
        {view === "triage" && <TriageGate scanId={currentScan.id} onComplete={() => setView("report")} />}
        {view === "report" && <FinalReport scanId={currentScan.id} />}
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
