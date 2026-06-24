export default function SevBadge({ label, color }) {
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
