"""Central configuration, loaded from environment variables / .env."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Docker: /app/app/config.py -> parents[2] == "/"   (data mounted at /data)
# Local:  <repo>/backend/app/config.py -> parents[2] == <repo>
_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", protected_namespaces=())

    app_name: str = "AI-Powered NIDS"
    environment: str = "development"
    log_level: str = "INFO"

    database_url: str = "postgresql+psycopg2://nids_user:change_me_nids@localhost:5432/nids"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    max_upload_mb: int = 50
    max_packets: int = 500_000
    max_persisted_flows: int = 5_000

    model_dir: str = str(_ROOT / "data" / "models")
    active_model: str = "lstm"
    ml_device: str = "cpu"
    ml_threshold: float = 0.5          # attack/benign decision threshold
    ml_alert_threshold: float = 0.8    # min probability to raise an ML-only alert

    # Rule thresholds (see detection/rule_engine.py)
    port_scan_min_targets: int = 20
    port_scan_max_probe_packets: int = 4
    syn_flood_min_halfopen: int = 100
    udp_flood_min_packets: int = 500
    udp_flood_min_pps: float = 200.0
    udp_flood_max_ports: int = 10
    spike_min_packets: int = 800
    spike_factor: float = 5.0
    spike_min_seconds: int = 5
    arp_unsolicited_min: int = 5
    rst_min_flows: int = 30
    rst_min_ratio: float = 0.5

    # Optional live capture: disabled by default
    live_capture_enabled: bool = False
    live_capture_interface: str = ""
    live_capture_ack_isolated_lab: bool = False
    live_capture_max_duration: int = 60
    live_capture_max_packets: int = 20_000

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()
