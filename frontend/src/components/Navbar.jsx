const HEALTH_STYLE = {
  ok: ["bg-emerald-400", "System healthy"],
  degraded: ["bg-amber-400", "Degraded (database down)"],
  unreachable: ["bg-red-500", "API unreachable"],
};

export default function Navbar({ health, ml }) {
  const [dot, label] = HEALTH_STYLE[health?.status] || ["bg-slate-500", "Checking..."];
  return (
    <header className="sticky top-0 z-10 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 md:px-6">
        <div className="flex items-center gap-3">
          <div className="grid h-9 w-9 place-items-center rounded-lg bg-cyan-500/15 font-mono text-cyan-300">N</div>
          <div>
            <h1 className="text-base font-semibold tracking-wide text-slate-100">AI-NIDS</h1>
            <p className="text-xs text-slate-500">Hybrid rule + deep-learning intrusion detection</p>
          </div>
        </div>
        <div className="flex items-center gap-3 text-xs">
          <span className="flex items-center gap-2 rounded-full border border-slate-800 px-3 py-1" title={label}>
            <span className={`h-2 w-2 rounded-full ${dot}`} />
            {label}
          </span>
          <span
            className={`rounded-full border px-3 py-1 ${
              ml?.available
                ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                : "border-amber-500/40 bg-amber-500/10 text-amber-300"
            }`}
            title={ml?.reason || ""}
          >
            {ml ? (ml.available ? `ML: ${ml.architecture.toUpperCase()} active` : "ML: unavailable") : "ML: ..."}
          </span>
        </div>
      </div>
    </header>
  );
}
