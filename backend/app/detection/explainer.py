"""Explainability: rule evidence (exact thresholds) and ML attribution (occlusion).

Honesty rules:
- Rule explanations quote the real threshold and observed value.
- ML "contribution" = drop in attack probability when ONE feature is replaced by the training
  mean (0 after scaling). It describes THIS model's local sensitivity, not real-world causation.
- "Heuristic indicators" are simple readings of the features and are labelled as heuristic.
"""
from __future__ import annotations

from typing import Any, Callable

import numpy as np

RECOMMENDED_ACTIONS: dict[str, str] = {
    "Port Scan": "Identify the scanning host, rate-limit or temporarily block it at the firewall, and review "
                 "which probed ports are exposed. Close unneeded services.",
    "SYN Flood": "Enable SYN cookies and connection rate limiting on the target, apply upstream filtering "
                 "(ACL / rate limit) for the flood source range, and monitor half-open connection counts.",
    "UDP Flood": "Rate-limit or drop UDP to the targeted service, restrict exposed UDP ports, and coordinate "
                 "upstream filtering if bandwidth is saturated.",
    "ARP Spoofing": "Isolate the offending MAC/port, verify the real owner of the contested IP, flush ARP caches, "
                    "and enable Dynamic ARP Inspection / static ARP entries for critical hosts.",
    "Duplicate ARP Replies": "Check the sender MAC against the asset inventory, inspect the switch port, and "
                             "enable Dynamic ARP Inspection if available.",
    "Traffic Spike": "Identify the top talkers during the spike, confirm whether it is a legitimate bulk "
                     "transfer or backup, and apply rate limiting if it is not.",
    "Suspicious Traffic Pattern": "Review the affected host's connection targets and logs; repeated resets "
                                  "can indicate probing or a misconfigured service.",
    "ML Anomaly": "Inspect the listed flows in Wireshark/TShark, correlate with host logs, and treat as a lead "
                  "to validate: no rule corroborates this model-only detection.",
}


def heuristic_indicators(f: dict[str, Any]) -> list[str]:
    """Simple, labelled-as-heuristic readings of aggregated or per-flow features."""
    g = lambda k: float(f.get(k, 0) or 0)  # noqa: E731
    out: list[str] = []
    if g("syn_count") > 0 and g("ack_count") == 0:
        out.append("SYN packets without any ACK (half-open connection pattern)")
    if g("packet_rate") >= 500:
        out.append(f"very high packet rate ({g('packet_rate'):.0f} pkt/s)")
    if g("unique_dst_ports") >= 20:
        out.append(f"many distinct destination ports ({g('unique_dst_ports'):.0f})")
    if g("udp_packets") >= 500:
        out.append(f"large UDP packet volume ({g('udp_packets'):.0f})")
    if g("rst_count") >= 10:
        out.append(f"many TCP resets ({g('rst_count'):.0f})")
    if g("total_packets") > 0 and g("avg_packet_size") and g("avg_packet_size") < 80:
        out.append(f"very small average packet size ({g('avg_packet_size'):.0f} B)")
    return out


def rule_evidence_text(rules: list[dict[str, Any]]) -> str:
    parts = []
    for r in rules:
        if r.get("operator") == "info":
            parts.append(f"{r['description']}: {r['observed']}")
        else:
            parts.append(f"{r['description']}: observed {r['observed']} (rule: {r['operator']} {r['threshold']})")
    return "; ".join(parts)


def ml_attribution(predict_fn: Callable[[np.ndarray], np.ndarray], x: np.ndarray, names: tuple[str, ...],
                   raw_features: dict[str, Any], top_k: int = 5) -> dict[str, Any]:
    """Occlusion with mean baseline on ONE scaled input ((F,) for MLP or (L, F) window for LSTM)."""
    x = np.asarray(x, dtype=np.float32)
    base = float(predict_fn(x[None])[0])
    n = len(names)
    batch = np.repeat(x[None], n, axis=0)
    for j in range(n):
        batch[j][..., j] = 0.0           # 0 == training mean after StandardScaler
    contrib = base - predict_fn(batch)
    order = np.argsort(-np.abs(contrib))[:top_k]
    top = [{"feature": names[j], "value": raw_features.get(names[j]), "contribution": float(contrib[j]),
            "effect": "raises attack probability" if contrib[j] > 0 else "lowers attack probability"}
           for j in order]
    return {
        "method": "occlusion_mean_baseline",
        "attack_probability": base,
        "top_features": top,
        "interpretation": ("Contribution = attack probability minus the probability after replacing that single "
                           "feature with its training mean. It shows this model's sensitivity to the feature, "
                           "not proof that the feature caused the traffic to be malicious. Correlated features "
                           "can share or mask credit."),
    }


def compose_explanation(category: str, detail: str, rules: list[dict[str, Any]], dl_prediction: str,
                        confidence: float | None, ml_expl: dict[str, Any] | None,
                        indicators: list[str], escalated: bool) -> str:
    parts = [detail] if detail else []
    if rules:
        parts.append("Rule evidence: " + rule_evidence_text(rules) + ".")
    if dl_prediction == "Unavailable":
        parts.append("Deep-learning detection is unavailable (no trained model loaded); this alert is rule-based only.")
    elif dl_prediction == "Not applicable":
        parts.append("This detection is not flow-based, so the deep-learning model was not applied.")
    else:
        parts.append(f"Deep-learning model predicts {dl_prediction} with confidence {confidence:.1%}.")
        if escalated:
            parts.append("Because the model agrees with the rule, severity was raised one level.")
        if ml_expl and ml_expl.get("top_features"):
            tops = ", ".join(f"{t['feature']} ({t['contribution']:+.3f})" for t in ml_expl["top_features"][:3])
            parts.append(f"Occlusion-based attribution (model sensitivity, not causation): {tops}.")
    if indicators:
        parts.append("Heuristic indicators (not model-derived): " + "; ".join(indicators) + ".")
    return " ".join(parts)
