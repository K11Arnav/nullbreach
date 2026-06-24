import { AGENT_COLORS, PIPELINE_AGENTS } from "../../constants";
import PayloadRenderer from "../context/PayloadRenderer";

interface HandoffCardProps {
  event: {
    agentCode: string;
    timestamp: string;
    message: string;
    payload?: Record<string, any>;
  };
}

export default function HandoffCard({ event }: HandoffCardProps) {
  const agent = PIPELINE_AGENTS.find(a => a.code === event.agentCode);
  const color = (AGENT_COLORS as any)[event.agentCode] || "#71717A";
  
  // Find next agent in sequence
  const agentOrder = ["PF", "A1", "A2", "A3", "A4", "A5", "A6"];
  const currentIdx = agentOrder.indexOf(event.agentCode);
  const nextAgentCode = agentOrder[currentIdx + 1] || "END";
  const nextAgent = PIPELINE_AGENTS.find(a => a.code === nextAgentCode);

  return (
    <div style={{
      margin: "24px 0",
      padding: "1px",
      background: `linear-gradient(135deg, ${color}40 0%, #27272A20 50%, ${color}10 100%)`,
      borderRadius: "12px",
      animation: "fadeUp 0.6s cubic-bezier(0.16, 1, 0.3, 1)",
      boxShadow: `0 8px 32px -8px ${color}15`,
    }}>
      <div style={{
        background: "#09090B",
        borderRadius: "11px",
        overflow: "hidden"
      }}>
        {/* Header */}
        <div style={{
          padding: "16px 20px",
          borderBottom: "1px solid #18181B",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            <div style={{
              width: "32px",
              height: "32px",
              borderRadius: "8px",
              background: `${color}15`,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              border: `1px solid ${color}30`
            }}>
              <span style={{ color, fontSize: "12px", fontWeight: "800" }}>{event.agentCode}</span>
            </div>
            <div>
              <div style={{ fontSize: "13px", fontWeight: "700", color: "#F4F4F5" }}>
                {agent?.name || "Agent"} Response
              </div>
              <div style={{ fontSize: "11px", color: "#71717A" }}>
                Generated at {event.timestamp}
              </div>
            </div>
          </div>
          
          <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#71717A" }}>
             <span style={{ fontSize: "11px", fontWeight: "600", textTransform: "uppercase" }}>Handoff</span>
             <span style={{ fontSize: "14px" }}>→</span>
             <span style={{ 
               fontSize: "11px", 
               fontWeight: "700", 
               color: nextAgentCode === "END" ? "#22C55E" : "#F4F4F5",
               background: nextAgentCode === "END" ? "#22C55E10" : "#27272A",
               padding: "2px 6px",
               borderRadius: "4px"
             }}>{nextAgentCode}</span>
          </div>
        </div>

        {/* Content Section */}
        <div style={{ padding: "20px" }}>
          <div style={{ 
            fontSize: "14px", 
            color: "#A1A1AA", 
            marginBottom: "16px", 
            lineHeight: "1.5",
            padding: "12px",
            background: `${color}05`,
            borderLeft: `3px solid ${color}`,
            borderRadius: "4px"
          }}>
            {event.message}
          </div>

          {event.payload && (
            <div style={{ 
              background: "#000000", 
              border: "1px solid #18181B", 
              borderRadius: "8px",
              padding: "16px"
            }}>
              <div style={{ 
                fontSize: "10px", 
                fontWeight: "700", 
                color: "#71717A", 
                textTransform: "uppercase", 
                letterSpacing: "0.1em",
                marginBottom: "12px",
                display: "flex",
                justifyContent: "space-between"
              }}>
                <span>Context Data Payload</span>
                <span style={{ color: `${color}80` }}>{Object.keys(event.payload).length} keys</span>
              </div>
              
              <PayloadRenderer 
                payload={event.payload} 
                type={getContextType(event.agentCode)} 
                collapsed={false} 
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function getContextType(code: string): any {
  const map: Record<string, string> = {
    A1: "repo_context",
    A2: "findings",
    A3: "strategy",
    A4: "evaluation",
    A5: "patch",
    A6: "probe_results"
  };
  return map[code] || "generic";
}
