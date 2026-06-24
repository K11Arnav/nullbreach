export default function ConfBar({ value, color, label }) {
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
