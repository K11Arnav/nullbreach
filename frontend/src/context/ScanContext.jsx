import { createContext, useContext, useRef, useState, useCallback, useEffect } from "react";

const ScanContext = createContext(null);

export function ScanProvider({ children }) {
  // Core scan identity - try to load from localStorage
  const [scanId, setScanId] = useState(() => localStorage.getItem("nb_scanId"));
  const [repoPath, setRepoPath] = useState(() => localStorage.getItem("nb_repoPath") || "");
  const [scanStatus, setScanStatus] = useState("idle");

  // Sync with localStorage
  useEffect(() => {
    if (scanId) localStorage.setItem("nb_scanId", scanId);
    else localStorage.removeItem("nb_scanId");
  }, [scanId]);

  useEffect(() => {
    if (repoPath) localStorage.setItem("nb_repoPath", repoPath);
    else localStorage.removeItem("nb_repoPath");
  }, [repoPath]);

  // Agent events stream
  const [agentEvents, setAgentEvents] = useState([]);
  
  // Human gate
  const [gateAlert, setGateAlert] = useState(null);
  
  // Summary
  const [summaryData, setSummaryData] = useState(null);

  // SSE connection ref
  const sseRef = useRef(null);

  const appendEvent = useCallback((event) => {
    setAgentEvents((prev) => [...prev, event]);
  }, []);

  const resetScan = useCallback(() => {
    setScanId(null);
    setRepoPath("");
    setScanStatus("idle");
    setAgentEvents([]);
    setGateAlert(null);
    setSummaryData(null);
    if (sseRef.current) {
      sseRef.current.close();
      sseRef.current = null;
    }
  }, []);

  return (
    <ScanContext.Provider value={{
      scanId, setScanId,
      repoPath, setRepoPath,
      scanStatus, setScanStatus,
      agentEvents, setAgentEvents, appendEvent,
      gateAlert, setGateAlert,
      summaryData, setSummaryData,
      sseRef,
      resetScan,
    }}>
      {children}
    </ScanContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useScan() {
  const ctx = useContext(ScanContext);
  if (!ctx) throw new Error("useScan must be used inside ScanProvider");
  return ctx;
}
