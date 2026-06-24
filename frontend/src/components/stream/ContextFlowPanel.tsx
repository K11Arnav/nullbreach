import { useMemo } from "react";
import AgentContextCard from "../context/AgentContextCard";

interface AgentEvent {
  timestamp: string;
  agentCode: string;
  type: string;
  message: string;
  detail?: string;
  payload?: Record<string, unknown>;
}

interface Props {
  events: AgentEvent[];
  activeAgent: string | null;
}

const PIPELINE_ORDER = ["PF", "A1", "A2", "A3", "A4", "A5", "A6", "GATE"];

export default function ContextFlowPanel({ events, activeAgent }: Props) {
  const byAgent = useMemo(() => {
    const map: Record<string, AgentEvent[]> = {};
    for (const ev of events) {
      if (!map[ev.agentCode]) map[ev.agentCode] = [];
      map[ev.agentCode].push(ev);
    }
    return map;
  }, [events]);

  const startedAgents = new Set(Object.keys(byAgent));
  const lastEvent = events[events.length - 1];
  const currentAgent = lastEvent?.agentCode ?? null;

  return (
    <div style={{
      background: "#09090B",
      border: "1px solid #27272A",
      borderRadius: 7,
      overflow: "hidden",
      height: "100%",
    }}>
      <div style={{
        padding: "10px 14px",
        borderBottom: "1px solid #18181B",
        display: "flex", alignItems: "center", justifyContent: "space-between",
      }}>
        <div>
          <div style={{
            fontSize: 9, color: "#52525B", letterSpacing: 2,
            textTransform: "uppercase" as const, marginBottom: 2,
          }}>
            Context Flow
          </div>
          <div style={{ fontSize: 11, color: "#71717A" }}>
            what each agent received and produced
          </div>
        </div>
        <div style={{ fontSize: 9, color: "#27272A" }}>
          {startedAgents.size}/{PIPELINE_ORDER.length} agents
        </div>
      </div>

      <div style={{
        padding: "10px 12px",
        overflowY: "auto",
        maxHeight: "calc(100vh - 180px)",
      }}>
        {PIPELINE_ORDER.filter(code => startedAgents.has(code)).map(code => (
          <AgentContextCard
            key={code}
            agentCode={code}
            events={byAgent[code] ?? []}
            isActive={currentAgent === code}
            isDone={startedAgents.has(code) && currentAgent !== code}
          />
        ))}

        {startedAgents.size === 0 && (
          <div style={{
            textAlign: "center" as const, padding: "40px 20px",
            fontSize: 11, color: "#27272A",
          }}>
            Waiting for pipeline to start...
          </div>
        )}
      </div>
    </div>
  );
}