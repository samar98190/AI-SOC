"""Live research evaluation metrics (Exp-1 through Exp-4) and Explainable AI (XAI) inspector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from ai.alert_correlation.correlation_engine import correlate_alerts
from ai.log_anomaly.predictor import predict_log_anomaly
from ai.phishing_detection.predictor import predict_phishing
from ai.url_detection.predictor import predict_url
from rag.retrieval.search_engine import RAGSearchEngine
from threat_intelligence.feeds.feed_manager import enrich_event_with_ti

ROOT = Path(__file__).resolve().parents[2]
_CACHED_METRICS: dict[str, Any] | None = None


def _binary_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    accuracy = round((tp + tn) / max(1, len(y_true)), 4)
    return {
        "samples": len(y_true),
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "accuracy": accuracy,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def compute_research_metrics(force_refresh: bool = False) -> dict[str, Any]:
    """Evaluate Exp-1 (ML), Exp-2 (Correlation), Exp-3 (Threat Intel), and Exp-4 (RAG) over repo data."""
    global _CACHED_METRICS
    if _CACHED_METRICS is not None and not force_refresh:
        return _CACHED_METRICS

    # Exp-1A: URL Detection
    urls_df = pd.read_csv(ROOT / "data" / "raw" / "urls.csv")
    url_true = urls_df["label"].astype(int).tolist()
    url_pred = [1 if predict_url(u)["risk_score"] >= 0.40 else 0 for u in urls_df["url"].tolist()]
    url_eval = _binary_metrics(url_true, url_pred)

    # Exp-1B: Phishing Detection
    emails_df = pd.read_csv(ROOT / "data" / "raw" / "phishing_emails.csv")
    email_true = emails_df["label"].astype(int).tolist()
    email_pred = [
        1
        if predict_phishing(
            subject=str(row["subject"]),
            body=str(row["body"]),
            sender=str(row["sender"]),
        )["risk_score"] >= 0.38
        else 0
        for _, row in emails_df.iterrows()
    ]
    phishing_eval = _binary_metrics(email_true, email_pred)

    # Exp-1C: Log Anomaly Detection
    logs_df = pd.read_csv(ROOT / "data" / "raw" / "security_logs.csv")
    log_true = logs_df["label"].astype(int).tolist()
    log_pred = [1 if predict_log_anomaly(row.to_dict())["is_anomaly"] else 0 for _, row in logs_df.iterrows()]
    anomaly_eval = _binary_metrics(log_true, log_pred)

    # Exp-2 & Exp-3: Correlation + Threat Intelligence / MITRE over sample kill chain
    sample_events = json.loads((ROOT / "data" / "sample" / "brute_force.json").read_text(encoding="utf-8"))["events"]
    sample_alerts = []
    mitre_hits = 0
    ti_hits = 0
    for idx, ev in enumerate(sample_events, start=1):
        anom = predict_log_anomaly(ev)
        ti = enrich_event_with_ti(ev)
        if ti.get("mitre_attck", {}).get("technique_id"):
            mitre_hits += 1
        if ti.get("ip_intelligence") or ti.get("domain_intelligence"):
            ti_hits += 1
        sample_alerts.append({
            "id": idx,
            "timestamp": ev.get("timestamp", ""),
            "source_ip": ev.get("source_ip"),
            "username": ev.get("username"),
            "event_type": ev.get("event_type"),
            "category": "Brute Force",
            "severity": "HIGH" if anom["anomaly_score"] >= 0.55 else "MEDIUM",
            "risk_score_100": anom["anomaly_score_100"],
        })
    correlated = correlate_alerts(sample_alerts)
    noise_reduction_pct = round((1.0 - len(correlated) / max(1, len(sample_alerts))) * 100, 1)

    # Exp-4: RAG Retrieval Relevance
    rag = RAGSearchEngine()
    rag_queries = [
        ("brute force ssh containment", "brute_force"),
        ("phishing email verification", "phishing"),
        ("incident response lifecycle", "incident_response"),
    ]
    rag_scores = []
    for q, _ in rag_queries:
        res = rag.retrieve(q, top_k=2)
        top_score = float(res["chunks"][0].get("rerank_score", res["chunks"][0].get("score", 0.0))) if res["chunks"] else 0.0
        rag_scores.append(top_score)
    avg_rag_score = round(sum(rag_scores) / max(1, len(rag_scores)), 4)

    _CACHED_METRICS = {
        "experiments": [
            {
                "id": "Exp-1",
                "name": "ML Detection Core",
                "modules": ["URL RandomForest", "Phishing NLP", "Log Anomaly Hybrid"],
                "primary_metric_label": "Avg F1 Score",
                "primary_metric_value": round((url_eval["f1_score"] + phishing_eval["f1_score"] + anomaly_eval["f1_score"]) / 3, 4),
            },
            {
                "id": "Exp-2",
                "name": "ML + Graph Alert Correlation",
                "modules": ["Exp-1", "Graph Clustering"],
                "primary_metric_label": "Noise Reduction",
                "primary_metric_value": noise_reduction_pct,
                "unit": "%",
            },
            {
                "id": "Exp-3",
                "name": "Correlation + Threat Intel & MITRE",
                "modules": ["Exp-2", "IOC Enrichment", "MITRE ATT&CK"],
                "primary_metric_label": "MITRE Mapping Coverage",
                "primary_metric_value": round((mitre_hits / max(1, len(sample_events))) * 100, 1),
                "unit": "%",
            },
            {
                "id": "Exp-4",
                "name": "Full Pipeline + RAG Investigation",
                "modules": ["Exp-3", "RAG Vector Store", "AI Copilot"],
                "primary_metric_label": "Top-1 RAG Relevance",
                "primary_metric_value": avg_rag_score,
            },
        ],
        "models": {
            "url_detector": url_eval,
            "phishing_detector": phishing_eval,
            "log_anomaly_detector": anomaly_eval,
        },
        "correlation_eval": {
            "raw_alerts": len(sample_alerts),
            "correlated_incidents": len(correlated),
            "noise_reduction_pct": noise_reduction_pct,
            "mitre_coverage_pct": round((mitre_hits / max(1, len(sample_events))) * 100, 1),
            "ioc_enrichment_pct": round((ti_hits / max(1, len(sample_events))) * 100, 1),
        },
        "rag_eval": {
            "benchmark_queries": len(rag_queries),
            "avg_top1_relevance": avg_rag_score,
        },
    }
    return _CACHED_METRICS


def explain_url_xai(url: str) -> dict[str, Any]:
    """Return full feature attribution and scoring breakdown for a URL."""
    res = predict_url(url)
    feats = res["features"]
    contributions = [
        {"feature": "high_risk_tld", "value": feats["high_risk_tld"], "weight_impact": 0.25 if feats["high_risk_tld"] else 0.0},
        {"feature": "brand_impersonation", "value": feats["brand_impersonation"], "weight_impact": 0.30 if feats["brand_impersonation"] else 0.0},
        {"feature": "has_ip_address", "value": feats["has_ip_address"], "weight_impact": 0.30 if feats["has_ip_address"] else 0.0},
        {"feature": "suspicious_keyword_count", "value": feats["suspicious_keyword_count"], "weight_impact": min(0.28, 0.14 * feats["suspicious_keyword_count"])},
        {"feature": "entropy", "value": feats["entropy"], "weight_impact": 0.10 if feats["entropy"] >= 4.35 else 0.0},
        {"feature": "subdomain_count", "value": feats["subdomain_count"], "weight_impact": 0.12 if feats["subdomain_count"] >= 2 else 0.0},
        {"feature": "is_https", "value": feats["is_https"], "weight_impact": 0.0 if feats["is_https"] else 0.10},
    ]
    return {
        "target": url,
        "classification": res["classification"],
        "risk_score_100": res["risk_score_100"],
        "confidence_pct": res["confidence_pct"],
        "reasons": res["reasons"],
        "feature_contributions": contributions,
        "raw_features": feats,
    }
