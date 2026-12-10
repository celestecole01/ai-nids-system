import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";

const SEV_COLORS = { Low: "#38bdf8", Medium: "#fbbf24", High: "#fb923c", Critical: "#ef4444" };
const PIE_COLORS = ["#22d3ee", "#a78bfa", "#34d399", "#fbbf24", "#f472b6", "#94a3b8"];
const TIP = { backgroundColor: "#0f172a", border: "1px solid #1e293b", borderRadius: 8, color: "#e2e8f0" };

function Panel({ title, subtitle, children }) {
  return (
    <section className="card">
      <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
      {subtitle && <p className="mb-2 text-xs text-slate-500">{subtitle}</p>}
      <div className="h-64">{children}</div>
    </section>
  );
}

const Empty = ({ text }) => (
  <div className="grid h-full place-items-center text-sm text-slate-500">{text}</div>
);
const Loading = () => <div className="h-full animate-pulse rounded bg-slate-800/60" />;

export default function TrafficChart({ traffic, loading }) {
  const pts = (traffic?.points || []).map((p) => ({
    time: new Date(p.timestamp).toLocaleTimeString([], { hour12: false }),
    packets: p.packets,
    bytes: p.bytes,
  }));
  return (
    <Panel
      title="Traffic activity"
      subtitle={traffic?.filename ? `Latest analysis: ${traffic.filename}` : "Packets per time bucket"}
    >
      {loading && !traffic ? <Loading /> : pts.length === 0 ? (
        <Empty text="No traffic yet. Upload a PCAP to begin." />
      ) : (
        <ResponsiveContainer>
          <AreaChart data={pts}>
            <defs>
              <linearGradient id="pk" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.5} />
                <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
            <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
            <YAxis stroke="#64748b" fontSize={11} />
            <Tooltip contentStyle={TIP} />
            <Area type="monotone" dataKey="packets" stroke="#22d3ee" fill="url(#pk)" />
          </AreaChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

export function ProtocolChart({ distribution, loading }) {
  const data = Object.entries(distribution || {}).map(([name, value]) => ({ name, value }));
  return (
    <Panel title="Protocol distribution" subtitle="Packets by protocol (all analyses)">
      {loading && !distribution ? <Loading /> : data.length === 0 ? <Empty text="No protocol data yet." /> : (
        <ResponsiveContainer>
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={2}>
              {data.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} stroke="none" />)}
            </Pie>
            <Tooltip contentStyle={TIP} />
            <Legend />
          </PieChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

export function SeverityChart({ distribution, loading }) {
  const data = ["Low", "Medium", "High", "Critical"].map((s) => ({ name: s, value: distribution?.[s] || 0 }));
  const empty = data.every((d) => d.value === 0);
  return (
    <Panel title="Alert severity" subtitle="Alerts by severity (all analyses)">
      {loading && !distribution ? <Loading /> : empty ? <Empty text="No alerts yet." /> : (
        <ResponsiveContainer>
          <BarChart data={data}>
            <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
            <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
            <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} />
            <Tooltip contentStyle={TIP} cursor={{ fill: "#1e293b55" }} />
            <Bar dataKey="value" radius={[6, 6, 0, 0]}>
              {data.map((d) => <Cell key={d.name} fill={SEV_COLORS[d.name]} />)}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}
