// All calls target the FastAPI endpoints defined in backend/app/routers and main.py.
const BASE = (import.meta.env.VITE_API_BASE_URL || "http://localhost:8000").replace(/\/$/, "");

async function request(path, options) {
  let res;
  try {
    res = await fetch(`${BASE}${path}`, options);
  } catch {
    throw new Error("Cannot reach the backend API");
  }
  let body = null;
  try {
    body = await res.json();
  } catch {
    /* non-JSON body */
  }
  if (!res.ok) throw new Error(body?.error?.message || `Request failed (${res.status})`);
  return body;
}

// /api/health answers 503 when the DB is down but still returns a JSON body.
export async function getHealth() {
  try {
    const res = await fetch(`${BASE}/api/health`);
    return await res.json();
  } catch {
    return { status: "unreachable", database: false, ml_available: false };
  }
}

export const getSummary = () => request("/api/metrics/summary");
export const getTraffic = (jobId) => request(`/api/metrics/traffic${jobId ? `?job_id=${jobId}` : ""}`);
export const getModelStatus = () => request("/api/models/status");
export const getAlert = (id) => request(`/api/alerts/${id}`);

export function getAlerts({ page = 1, page_size = 10, severity = "", category = "", job_id = "" } = {}) {
  const q = new URLSearchParams({ page, page_size });
  if (severity) q.set("severity", severity);
  if (category) q.set("category", category);
  if (job_id) q.set("job_id", job_id);
  return request(`/api/alerts?${q.toString()}`);
}

// XMLHttpRequest (not fetch) so we can report upload progress.
export function uploadPcap(file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${BASE}/api/analyze/pcap`);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(Math.round((e.loaded / e.total) * 100));
    };
    xhr.onload = () => {
      let body = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        /* ignore */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body);
      else reject(new Error(body?.error?.message || `Upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new Error("Cannot reach the backend API"));
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}
