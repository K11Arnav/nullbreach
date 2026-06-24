import { Routes, Route, Navigate, NavLink, useNavigate } from "react-router-dom";
import { useScan } from "./context/ScanContext";
import Dashboard from "./pages/Dashboard";
import LiveStream from "./components/stream/LiveStream";
import FindingsPage from "./pages/FindingsPage";
import ReportsPage from "./pages/ReportsPage";

export default function App() {
  const { scanStatus } = useScan();
  const navigate = useNavigate();

  const NAV_ITEMS = [
    { id: "dashboard", label: "Dashboard", path: "/dashboard" },
    { id: "live", label: "Live Engine", path: "/live" },
    { id: "findings", label: "Findings", path: "/findings" },
    { id: "reports", label: "Reports", path: "/reports" },
  ];

  return (
    <div style={{ minHeight: "100vh", background: "#000", fontFamily: "Inter, sans-serif", color: "#F4F4F5" }}>
      <style>{`
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: #000; }
        ::-webkit-scrollbar-thumb { background: #27272A; border-radius: 2px; }
        @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        
        .nav-item {
          background: transparent;
          border: none;
          cursor: pointer;
          font-size: 13px;
          font-weight: 500;
          color: #71717A;
          padding: 8px 16px;
          border-radius: 6px;
          transition: all 0.2s;
          text-decoration: none;
        }
        .nav-item:hover {
          color: #fff;
        }
        .nav-item--active {
          background: #18181B;
          color: #fff;
        }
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
          <div style={{ display: "flex", alignItems: "center", gap: "12px", cursor: "pointer" }} onClick={() => navigate("/")}>
            <div style={{ width: "24px", height: "24px", background: "#EF4444", borderRadius: "4px", display: "flex", alignItems: "center", justifyItems: "center" }}>
                <div style={{ width: "12px", height: "12px", border: "2px solid #000", margin: "auto" }}></div>
            </div>
            <span style={{ fontSize: "16px", fontWeight: "700", color: "#fff", letterSpacing: "-0.02em" }}>NULLBREACH</span>
          </div>
          <div style={{ display: "flex", gap: "8px" }}>
            {NAV_ITEMS.map(item => (
              <NavLink 
                key={item.id} 
                to={item.path} 
                className={({ isActive }) => isActive ? "nav-item nav-item--active" : "nav-item"}
              >
                {item.label}
              </NavLink>
            ))}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <div style={{ width: "6px", height: "6px", borderRadius: "50%", background: scanStatus === "running" ? "#EF4444" : "#22C55E", animation: scanStatus === "running" ? "pulse 2s infinite" : "none" }} />
            <span style={{ fontSize: "12px", color: "#71717A", fontWeight: "500" }}>
              {scanStatus === "running" ? "Scan In Progress" : "System Online"}
            </span>
          </div>
        </div>
      </nav>

      <main style={{ minHeight: "calc(100vh - 64px)" }}>
        <Routes>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/live" element={<LiveStream />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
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
