const fmt = (n) => (n ?? 0).toLocaleString();

export default function StatsCards({ summary, loading }) {
  const cards = [
    { label: "Packets analysed", value: summary?.total_packets, tone: "text-cyan-300" },
    { label: "Flows analysed", value: summary?.total_flows, tone: "text-sky-300" },
    { label: "Total alerts", value: summary?.total_alerts, tone: "text-amber-300" },
    { label: "Critical alerts", value: summary?.critical_alerts, tone: "text-red-400" },
  ];
  return (
    <section className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      {cards.map((c) => (
        <div key={c.label} className="card">
          <p className="text-xs uppercase tracking-wider text-slate-500">{c.label}</p>
          {loading && !summary ? (
            <div className="mt-2 h-8 w-24 animate-pulse rounded bg-slate-800" />
          ) : (
            <p className={`mt-1 font-mono text-3xl font-semibold ${c.tone}`}>{fmt(c.value)}</p>
          )}
        </div>
      ))}
    </section>
  );
}
