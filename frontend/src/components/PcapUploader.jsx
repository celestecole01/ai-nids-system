import { useRef, useState } from "react";
import { uploadPcap } from "../api/client.js";

export default function PcapUploader({ onComplete }) {
  const inputRef = useRef(null);
  const [drag, setDrag] = useState(false);
  const [progress, setProgress] = useState(0);
  const [phase, setPhase] = useState("idle"); // idle | uploading | analysing | done | error
  const [message, setMessage] = useState("");
  const [result, setResult] = useState(null);

  async function handle(file) {
    if (!file) return;
    if (!/\.(pcap|pcapng)$/i.test(file.name)) {
      setPhase("error");
      setMessage("Only .pcap and .pcapng files are accepted.");
      return;
    }
    setPhase("uploading");
    setProgress(0);
    setResult(null);
    try {
      const job = await uploadPcap(file, (p) => {
        setProgress(p);
        if (p >= 100) setPhase("analysing");
      });
      setResult(job);
      setPhase("done");
      setMessage("");
      onComplete?.();
    } catch (e) {
      setPhase("error");
      setMessage(e.message);
    } finally {
      if (inputRef.current) inputRef.current.value = "";
    }
  }

  const busy = phase === "uploading" || phase === "analysing";

  return (
    <section className="card flex flex-col">
      <h2 className="text-sm font-semibold text-slate-100">Analyse a capture</h2>
      <p className="mb-3 text-xs text-slate-500">Offline analysis of .pcap / .pcapng files</p>

      <div
        onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); if (!busy) handle(e.dataTransfer.files[0]); }}
        onClick={() => !busy && inputRef.current?.click()}
        className={`grid flex-1 cursor-pointer place-items-center rounded-lg border-2 border-dashed p-6 text-center text-sm transition ${
          drag ? "border-cyan-400 bg-cyan-400/5" : "border-slate-700 hover:border-slate-500"
        } ${busy ? "pointer-events-none opacity-70" : ""}`}
      >
        <input ref={inputRef} type="file" accept=".pcap,.pcapng" className="hidden"
               onChange={(e) => handle(e.target.files[0])} />
        <div>
          <p className="text-slate-300">Drop a PCAP here or click to browse</p>
          <p className="mt-1 text-xs text-slate-500">Content is validated server-side</p>
        </div>
      </div>

      {busy && (
        <div className="mt-3">
          <div className="h-2 overflow-hidden rounded bg-slate-800">
            <div className={`h-full bg-cyan-400 transition-all ${phase === "analysing" ? "animate-pulse" : ""}`}
                 style={{ width: `${progress}%` }} />
          </div>
          <p className="mt-1 text-xs text-slate-400">
            {phase === "uploading" ? `Uploading... ${progress}%` : "Analysing flows and running detection..."}
          </p>
        </div>
      )}
      {phase === "error" && <p className="mt-3 rounded bg-red-500/10 p-2 text-xs text-red-300">{message}</p>}
      {phase === "done" && result && (
        <div className="mt-3 rounded bg-emerald-500/10 p-2 text-xs text-emerald-300">
          <p className="font-medium">{result.filename}</p>
          <p>
            {result.packet_count.toLocaleString()} packets, {result.flow_count.toLocaleString()} flows,{" "}
            {result.alert_count} alerts ({result.ml_available ? `ML: ${result.ml_architecture}` : "rules only"}) in{" "}
            {Math.round(result.timings?.total_ms ?? 0)} ms
          </p>
        </div>
      )}
    </section>
  );
}
