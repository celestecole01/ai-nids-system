import { useCallback, useEffect, useState } from "react";
import { getAlerts, getHealth, getSummary, getTraffic } from "./api/client.js";
import Navbar from "./components/Navbar.jsx";
import StatsCards from "./components/StatsCards.jsx";
import TrafficChart, { ProtocolChart, SeverityChart } from "./components/TrafficChart.jsx";
import PcapUploader from "./components/PcapUploader.jsx";
import AlertsTable from "./components/AlertsTable.jsx";

const POLL_MS = 5000; // simple, reliable refresh strategy
const PAGE_SIZE = 10;

export default function App() {
  const [health, setHealth] = useState(null);
  const [summary, setSummary] = useState(null);
  const [traffic, setTraffic] = useState(null);
  const [alerts, setAlerts] = useState(null);
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ severity: "", category: "" });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const [h, s, t, a] = await Promise.all([
        getHealth(),
        getSummary(),
        getTraffic(),
        getAlerts({ page, page_size: PAGE_SIZE, ...filters }),
      ]);
      setHealth(h);
      setSummary(s);
      setTraffic(t);
      setAlerts(a);
      setError(null);
    } catch (e) {
      setError(e.message);
      setHealth(await getHealth());
    } finally {
      setLoading(false);
    }
  }, [page, filters]);

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, POLL_MS);
    return () => clearInterval(id);
  }, [refresh]);

  const onFilters = (next) => {
    setFilters(next);
    setPage(1);
  };

  return (
    <div className="min-h-screen">
      <Navbar health={health} ml={summary?.ml} />
      <main className="mx-auto max-w-7xl space-y-6 p-4 md:p-6">
        {error && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
            {error}. Retrying every {POLL_MS / 1000}s.
          </div>
        )}
        {summary && !summary.ml.available && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-200">
            ML detection unavailable: {summary.ml.reason || "no trained model"}. Rule-based detection is fully operational.
          </div>
        )}

        <StatsCards summary={summary} loading={loading} />

        <div className="grid gap-6 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <TrafficChart traffic={traffic} loading={loading} />
          </div>
          <PcapUploader onComplete={refresh} />
        </div>

        <div className="grid gap-6 md:grid-cols-2">
          <ProtocolChart distribution={summary?.protocol_distribution} loading={loading} />
          <SeverityChart distribution={summary?.severity_distribution} loading={loading} />
        </div>

        <AlertsTable
          data={alerts}
          loading={loading}
          page={page}
          onPage={setPage}
          filters={filters}
          onFilters={onFilters}
          categories={Object.keys(summary?.category_distribution || {})}
        />
      </main>
    </div>
  );
}
