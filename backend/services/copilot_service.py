"""Role-aware AI SOC Copilot service grounded in live DB telemetry, TI, ML detectors, and RAG."""

from __future__ import annotations

import os
import re
from typing import Any

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from ai.url_detection.predictor import predict_url
from backend.auth.authorization import enforce_tenant_access
from backend.auth.rbac import PERSONAL_ROLES, Role
from backend.database.models import Alert, Incident, ScanRecord, User
from backend.database.repositories.alert_repo import AlertRepository
from backend.database.repositories.incident_repo import IncidentRepository
from rag.retrieval.context_builder import sanitize_untrusted_text
from rag.retrieval.search_engine import RAGSearchEngine
from threat_intelligence.ioc.domain_analyzer import analyze_domain
from threat_intelligence.ioc.ioc_extractor import extract_iocs
from threat_intelligence.ioc.ip_analyzer import analyze_ip

URL_RE = re.compile(r"https?://[^\s<>'\"`]+", re.IGNORECASE)
INCIDENT_CODE_RE = re.compile(r"\bINCIDENT-\d+\b", re.IGNORECASE)

_rag_engine: RAGSearchEngine | None = None


def _get_rag() -> RAGSearchEngine:
    global _rag_engine
    if _rag_engine is None:
        _rag_engine = RAGSearchEngine()
    return _rag_engine


def _call_optional_llm(system_prompt: str, user_prompt: str) -> str | None:
    api_key = os.getenv("LLM_API_KEY", "").strip()
    if not api_key:
        return None
    base_url = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.getenv("LLM_MODEL", "gpt-4o-mini")
    try:
        resp = httpx.post(
            f"{base_url}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.15,
            },
            timeout=12.0,
        )
        if resp.status_code == 200:
            return resp.json()["choices"][0]["message"]["content"]
    except Exception:
        return None
    return None


def _analyze_inline_indicators(text: str, include_ti: bool) -> dict[str, list[dict[str, Any]]]:
    """Run live ML URL detection and Threat Intelligence enrichment on indicators in the user's message."""
    urls_found: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for raw_url in URL_RE.findall(text)[:3]:
        clean = raw_url.rstrip(".,;:)")
        if clean in seen_urls:
            continue
        seen_urls.add(clean)
        pred = predict_url(clean)
        entry: dict[str, Any] = {
            "url": clean,
            "classification": pred["classification"],
            "risk_score_100": pred["risk_score_100"],
            "advisory": pred["advisory"],
        }
        if include_ti:
            entry["reasons"] = pred["reasons"][:4]
        urls_found.append(entry)

    iocs = extract_iocs(text)
    ips_found: list[dict[str, Any]] = []
    domains_found: list[dict[str, Any]] = []
    if include_ti:
        ips_found = [analyze_ip(ip) for ip in iocs["ips"][:3]]
        domains_found = [analyze_domain(dom) for dom in iocs["domains"][:3]]

    return {"urls": urls_found, "ips": ips_found, "domains": domains_found}


def _build_personal_context(db: Session, user: User) -> dict[str, Any]:
    scans = (
        db.query(ScanRecord)
        .filter(ScanRecord.user_id == user.id)
        .order_by(ScanRecord.created_at.desc())
        .limit(10)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.user_id == user.id)
        .order_by(Alert.created_at.desc())
        .limit(10)
        .all()
    )
    open_alerts = [a for a in alerts if a.status == "OPEN"]
    risky_scans = [s for s in scans if s.risk_score_100 >= 40]
    return {
        "mode": "personal",
        "open_alerts": len(open_alerts),
        "total_recent_scans": len(scans),
        "risky_scans": len(risky_scans),
        "recent_scans": [
            {
                "type": s.scan_type,
                "target": s.target,
                "classification": s.classification,
                "risk_score_100": s.risk_score_100,
            }
            for s in scans[:5]
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "risk_score_100": a.risk_score_100,
            }
            for a in open_alerts[:4]
        ],
    }


def _build_enterprise_context(
    db: Session,
    user: User,
    incident_id: int | None,
    query_text: str,
) -> tuple[dict[str, Any], Incident | None]:
    org_scope = None if user.role == Role.SUPER_ADMIN.value else user.organization_id
    alert_repo = AlertRepository(db)
    inc_repo = IncidentRepository(db)

    focused_incident: Incident | None = None
    if incident_id is not None:
        focused_incident = inc_repo.get_by_id(incident_id)
        if focused_incident is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
        enforce_tenant_access(user, focused_incident.organization_id)
    else:
        code_match = INCIDENT_CODE_RE.search(query_text)
        if code_match:
            candidate = db.query(Incident).filter(Incident.incident_code == code_match.group(0).upper()).first()
            if candidate is not None and (org_scope is None or candidate.organization_id == org_scope):
                focused_incident = candidate

    alerts = alert_repo.list_alerts(organization_id=org_scope, limit=30)
    incidents = inc_repo.list_incidents(organization_id=org_scope, limit=15)
    open_alerts = [a for a in alerts if a.status == "OPEN"]
    open_incidents = [i for i in incidents if i.status != "RESOLVED"]

    ctx: dict[str, Any] = {
        "mode": "enterprise",
        "open_alerts": len(open_alerts),
        "high_critical_alerts": sum(1 for a in open_alerts if a.severity in {"HIGH", "CRITICAL"}),
        "open_incidents": len(open_incidents),
        "incident_code": focused_incident.incident_code if focused_incident else None,
        "top_incidents": [
            {
                "id": i.id,
                "incident_code": i.incident_code,
                "title": i.title,
                "severity": i.severity,
                "risk_score_100": i.risk_score_100,
                "status": i.status,
            }
            for i in incidents[:5]
        ],
        "top_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "category": a.category,
                "severity": a.severity,
                "source_ip": a.source_ip,
                "risk_score_100": a.risk_score_100,
            }
            for a in open_alerts[:5]
        ],
    }
    if focused_incident is not None:
        ctx["focused_incident"] = {
            "incident_code": focused_incident.incident_code,
            "title": focused_incident.title,
            "severity": focused_incident.severity,
            "status": focused_incident.status,
            "risk_score_100": focused_incident.risk_score_100,
            "source_ips": focused_incident.source_ips or [],
            "affected_users": focused_incident.affected_users or [],
            "categories": focused_incident.categories or [],
            "timeline_steps": len(focused_incident.timeline or []),
            "summary": focused_incident.investigation_summary or "",
        }
    return ctx, focused_incident


def _format_grounded_reply(
    question: str,
    is_personal: bool,
    live_ctx: dict[str, Any],
    findings: dict[str, list[dict[str, Any]]],
    rag_chunks: list[dict[str, Any]],
) -> str:
    sections: list[str] = []

    if findings["urls"] or findings["ips"] or findings["domains"]:
        lines = ["### Live Indicator Analysis"]
        for u in findings["urls"]:
            lines.append(
                f"- **URL** `{u['url']}`: **{u['classification']}** (Risk `{u['risk_score_100']}/100`) — {u['advisory']}"
            )
        for ip in findings["ips"]:
            lines.append(
                f"- **IP** `{ip['indicator']}`: reputation **{ip.get('reputation', 'unknown')}** "
                f"(country `{ip.get('country', 'N/A')}`, type `{ip.get('threat_type', 'none')}`)"
            )
        for dom in findings["domains"]:
            lines.append(
                f"- **Domain** `{dom['indicator']}`: reputation **{dom.get('reputation', 'neutral')}** "
                f"(threat `{dom.get('threat_type', 'none')}`)"
            )
        sections.append("\n".join(lines))

    if is_personal:
        scans = live_ctx.get("recent_scans", [])
        alerts = live_ctx.get("recent_alerts", [])
        lines = [
            "### Personal Shield Status",
            f"- Open account alerts: **{live_ctx['open_alerts']}** | Recent risky scans: **{live_ctx['risky_scans']}** / {live_ctx['total_recent_scans']}",
        ]
        if scans:
            top_scan = scans[0]
            lines.append(
                f"- Latest scan: `{top_scan['target']}` -> **{top_scan['classification']}** ({top_scan['risk_score_100']}/100)"
            )
        if alerts:
            lines.append(f"- Top open alert: **{alerts[0]['title']}** ({alerts[0]['severity']})")
        sections.append("\n".join(lines))
    else:
        focused = live_ctx.get("focused_incident")
        if focused:
            lines = [
                f"### Incident Focus: {focused['incident_code']} ({focused['severity']})",
                f"- **Title**: {focused['title']}",
                f"- **Status**: {focused['status']} | **Risk**: {focused['risk_score_100']}/100 | **Timeline steps**: {focused['timeline_steps']}",
                f"- **Source IPs**: {', '.join(focused['source_ips']) or 'None'} | **Users**: {', '.join(focused['affected_users']) or 'None'}",
            ]
            if focused["summary"]:
                lines.append(f"- **Investigation Summary**: {focused['summary']}")
            sections.append("\n".join(lines))
        else:
            lines = [
                "### Enterprise SOC Live Telemetry",
                f"- Open alerts: **{live_ctx['open_alerts']}** ({live_ctx['high_critical_alerts']} HIGH/CRITICAL) | Active incidents: **{live_ctx['open_incidents']}**",
            ]
            if live_ctx["top_incidents"]:
                top_inc = live_ctx["top_incidents"][0]
                lines.append(
                    f"- Highest priority incident: **{top_inc['incident_code']}** — {top_inc['title']} ({top_inc['severity']}, {top_inc['risk_score_100']}/100)"
                )
            if live_ctx["top_alerts"]:
                top_al = live_ctx["top_alerts"][0]
                lines.append(
                    f"- Latest open alert: **{top_al['title']}** ({top_al['category']}, IP `{top_al.get('source_ip') or 'N/A'}`)"
                )
            sections.append("\n".join(lines))

    if rag_chunks:
        lines = ["### Playbook & MITRE ATT&CK Guidance"]
        for ch in rag_chunks[:2]:
            title = ch.get("metadata", {}).get("title", "SOC Playbook")
            excerpt = " ".join(ch["text"].splitlines()[:4]).strip()[:260]
            lines.append(f"- **{title}**: {excerpt}")
        sections.append("\n".join(lines))

    q_lower = question.lower()
    if "brute" in q_lower or "login" in q_lower or "ssh" in q_lower:
        sections.append(
            "### Recommended Next Action\n"
            "- Block repeated offending source IP(s), enforce MFA, and check successful logins following failed bursts."
        )
    elif "phish" in q_lower or "url" in q_lower or "email" in q_lower or findings["urls"]:
        sections.append(
            "### Recommended Next Action\n"
            "- Do not open unverified credential links; quarantine suspicious emails and rotate passwords if any link was clicked."
        )
    elif not is_personal:
        sections.append(
            "### Recommended Next Action\n"
            "- Select an incident above to drill into its timeline, or paste any suspicious URL, IP, or domain for instant enrichment."
        )

    return "\n\n".join(sections)


def get_copilot_suggestions(db: Session, user: User) -> dict[str, Any]:
    """Return role-appropriate quick prompts and live context metrics."""
    is_personal = Role(user.role) in PERSONAL_ROLES
    if is_personal:
        ctx = _build_personal_context(db, user)
        prompts = [
            "Summarize my current personal security risk and alerts",
            "Check this URL: http://secure-login-example.xyz/verify/account",
            "How do I spot a credential phishing email?",
            "What should I do if I downloaded a suspicious file?",
        ]
        return {"mode": "personal", "context": ctx, "suggestions": prompts}

    ctx, _ = _build_enterprise_context(db, user, incident_id=None, query_text="")
    prompts = [
        "Summarize our highest-risk open incidents and alerts",
        "Check IP 185.220.101.45 and domain micros0ft-verify.xyz",
        "What is our containment playbook for Brute Force SSH attacks?",
        "Analyze URL http://secure-login-example.xyz/verify/account with MITRE context",
    ]
    return {"mode": "enterprise", "context": ctx, "suggestions": prompts}


def run_copilot_chat(
    db: Session,
    user: User,
    message: str,
    incident_id: int | None = None,
    history: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Answer a cybersecurity question grounded in live DB context, ML/TI scanners, and RAG."""
    safe_message = sanitize_untrusted_text(message).strip()
    is_personal = Role(user.role) in PERSONAL_ROLES

    if is_personal and incident_id is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Personal accounts cannot access enterprise incidents",
        )

    findings = _analyze_inline_indicators(safe_message, include_ti=not is_personal)

    if is_personal:
        live_ctx = _build_personal_context(db, user)
        focused_incident = None
    else:
        live_ctx, focused_incident = _build_enterprise_context(db, user, incident_id=incident_id, query_text=safe_message)

    rag_query = safe_message
    if focused_incident is not None:
        rag_query = f"{focused_incident.title} {' '.join(focused_incident.categories or [])} {safe_message}"
    rag_res = _get_rag().retrieve(rag_query, top_k=3)

    fallback_reply = _format_grounded_reply(
        question=safe_message,
        is_personal=is_personal,
        live_ctx=live_ctx,
        findings=findings,
        rag_chunks=rag_res["chunks"],
    )

    history_text = ""
    if history:
        trimmed = history[-4:]
        history_text = "\n".join(
            f"{sanitize_untrusted_text(str(h.get('role', 'user')))}: {sanitize_untrusted_text(str(h.get('content', '')))[:300]}"
            for h in trimmed
        )

    llm_prompt = (
        f"Mode: {'Personal Guard' if is_personal else 'Enterprise SOC'}\n"
        f"Recent Chat:\n{history_text or 'None'}\n\n"
        f"User Question: {safe_message}\n\n"
        f"Observed Live Context: {live_ctx}\n"
        f"Inline Indicator Findings: {findings}\n\n"
        f"Retrieved SOPs & Playbooks:\n{rag_res['context']}"
    )
    llm_reply = _call_optional_llm(
        system_prompt=(
            "You are AI-SOC Copilot, a factual cybersecurity assistant. "
            "Ground every statement strictly in the Observed Live Context, Inline Indicator Findings, and Retrieved SOPs. "
            "Never invent alerts, IPs, hashes, or incident IDs."
        ),
        user_prompt=llm_prompt,
    )

    followups = (
        [
            "What signs confirm a phishing URL?",
            "List my latest risky scans",
        ]
        if is_personal
        else [
            "What MITRE ATT&CK techniques apply to our open incidents?",
            "Give step-by-step containment actions for the top incident",
        ]
    )

    return {
        "reply": llm_reply or fallback_reply,
        "mode": live_ctx["mode"],
        "rag_sources": [
            {
                "id": c["id"],
                "title": c.get("metadata", {}).get("title", "SOP"),
                "score": c.get("rerank_score", c.get("score", 0.0)),
                "excerpt": c["text"][:240],
            }
            for c in rag_res["chunks"]
        ],
        "inline_findings": findings,
        "live_context": live_ctx,
        "suggested_followups": followups,
    }
