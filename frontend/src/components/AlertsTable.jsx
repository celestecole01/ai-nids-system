import { Fragment, useState } from "react";
import { getAlert } from "../api/client.js";

const SEV_STYLE = {
  Low: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Critical: "bg-red-500/15 text-red-300 border-red-500/40",
};

const Badge = ({ sev }) => (
  <span className={`rounded border px-2 py-0.5 text-xs font-medium ${SEV_STYLE[sev] || ""}`}>{sev}</span>
);

function Detail({ alert }) {
  const ml = alert.ml_explanation;
  const indicators = alert.features?.heuristic_indicators || [];
  return (
    <div className="grid gap-4 p-4 text-sm md:grid-cols-2">
      <div className="space-y-3">
        <div>
          <h4 className="text-xs font-semibold uppercase text-slate-500">Explanation</h4>
          <p className="mt-1 text-slate-300">{alert.explanation}</p>
        </div>
        <div>
          <h4 className="text-xs font-semibold uppercase text-slate-500">Recommended action</h4>
          <p className="mt-1 text-emerald-300">{alert.recommended_action}</p>
        </div>
        {indicators.length > 0 && (
          <div>
            <h4 className="text-xs font-semibold uppercase text-slate-500">Heuristic indicators (not model-derived)</h4>
            <ul className="mt-1 list-inside list-disc text-slate-400">
              {indicators.map((i) => <li key={i}>{i}</li>)}
            </ul>
          </div>
        )}
      </div>
      <div className="space-y-3">
        <div>
          <h4 className="text-xs font-semibold uppercase text-slate-500">Triggered rules</h4>
          <table className="mt-1 w-full text-xs">
            <tbody>
              {alert.rules.map((r, i) => (
                <tr key={i} className="border-b border-slate-800">
                  <td className="py-1 pr-2 font-mono text-cyan-300">{r.rule}</td>
                  <td className="py-1 pr-2 text-slate-400">{r.description}</td>
                  <td className="py-1 text-right font-mono">
                    {r.operator === "info" ? "" : `${r.operator} ${r.threshold} | `}
                    {typeof r.observed === "object" ? JSON.stringify(r.observed) : String(r.observed)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div>
          <h4 className="text-xs font-semibold uppercase text-slate-500">Deep-learning result</h4>
          <p className="mt-1 text-slate-300">
            {alert.dl_prediction}
            {alert.confidence != null && ` (confidence ${(alert.confidence * 100).toFixed(1)}%)`}
          </p>
          {ml?.top_features && (
            <>
              <p className="mt-2 text-xs text-slate-500">
                Occlusion attribution, model sensitivity rather than causation:
              </p>
              <ul className="mt-1 space-y-1 font-mono text-xs">
                {ml.top_features.map((f) => (
                  <li key={f.feature} className="flex justify-between gap-3">
                    <span>{f.feature}</span>
                    <span className={f.contribution > 0 ? "text-red-300" : "text-sky-300"}>
                      {f.contribution > 0 ? "+" : ""}{f.contribution.toFixed(3)}
                    </span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export default function AlertsTable({ data, loading, page, onPage, filters, onFilters, categories }) {
  const [openId, setOpenId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailError, setDetailError] = useState(null);

  async function toggle(id) {
    if (openId === id) return setOpenId(null);
    setOpenId(id);
    setDetail(null);
    setDetailError(null);
    try {
      setDetail(await getAlert(id)); // GET /api/alerts/{id}
    } catch (e) {
      setDetailError(e.message);
    }
  }

  const items = data?.items || [];
  const sel = "rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200";

  return (
    <section className="card">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold text-slate-100">
          Recent alerts {data && <span className="text-slate-500">({data.total})</span>}
        </h2>
        <div className="flex gap-2">
          <select className={sel} value={filters.severity} onChange={(e) => onFilters({ ...filters, severity: e.target.value })}>
            <option value="">All severities</option>
            {["Low", "Medium", "High", "Critical"].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select className={sel} value={filters.category} onChange={(e) => onFilters({ ...filters, category: e.target.value })}>
            <option value="">All categories</option>
            {categories.map((c) => <option key={c}>{c}</option>)}
          </select>
        </div>
      </div>

      {loading && !data ? (
        <div className="space-y-2">{[0, 1, 2].map((i) => <div key={i} className="h-10 animate-pulse rounded bg-slate-800" />)}</div>
      ) : items.length === 0 ? (
        <p className="py-8 text-center text-sm text-slate-500">No alerts match. Analyse a capture to generate alerts.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Severity</th><th className="p-2">Category</th><th className="p-2">Source</th>
                <th className="p-2">Destination</th><th className="p-2">ML</th><th className="p-2">Detected</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <Fragment key={a.id}>
                  <tr onClick={() => toggle(a.id)} className="cursor-pointer border-t border-slate-800 hover:bg-slate-800/40">
                    <td className="p-2"><Badge sev={a.severity} /></td>
                    <td className="p-2 text-slate-200">{a.category}</td>
                    <td className="p-2 font-mono text-xs">{a.src_ip || "-"}</td>
                    <td className="p-2 font-mono text-xs">{a.dst_ip || "-"}</td>
                    <td className="p-2 text-xs text-slate-400">
                      {a.dl_prediction}{a.confidence != null && ` ${(a.confidence * 100).toFixed(0)}%`}
                    </td>
                    <td className="p-2 text-xs text-slate-500">{new Date(a.detected_at).toLocaleString()}</td>
                  </tr>
                  {openId === a.id && (
                    <tr className="bg-slate-950/60">
                      <td colSpan={6}>
                        {detailError ? <p className="p-4 text-sm text-red-300">{detailError}</p>
                          : detail ? <Detail alert={detail} />
                          : <p className="p-4 text-sm text-slate-500">Loading explanation...</p>}
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {data && data.pages > 1 && (
        <div className="mt-3 flex items-center justify-end gap-2 text-xs">
          <button className={sel} disabled={page <= 1} onClick={() => onPage(page - 1)}>Prev</button>
          <span className="text-slate-400">Page {page} of {data.pages}</span>
          <button className={sel} disabled={page >= data.pages} onClick={() => onPage(page + 1)}>Next</button>
        </div>
      )}
    </section>
  );
}
