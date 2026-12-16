"""Evidence report export (JSON / standalone HTML) and official reporting links."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict

_SAFE_B64_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")

PLATFORM_REPORTING_LINKS: Dict[str, Dict[str, str]] = {
    "instagram": {
        "label": "Report Instagram Impersonation",
        "url": "https://help.instagram.com/370054663112398",
        "instructions": "Open the profile -> '...' menu -> Report -> Pretending to be someone else.",
    },
    "facebook": {
        "label": "Report Facebook Impersonation",
        "url": "https://www.facebook.com/help/174210519303259",
        "instructions": "Open the profile -> '...' menu -> Find support or report -> Pretending to be someone.",
    },
    "twitter": {
        "label": "Report X (Twitter) Impersonation",
        "url": "https://help.twitter.com/en/safety-and-security/report-impersonation",
        "instructions": "Open the profile -> '...' menu -> Report -> Impersonation.",
    },
    "linkedin": {
        "label": "Report LinkedIn Impersonation",
        "url": "https://www.linkedin.com/help/linkedin/answer/a1342696",
        "instructions": "Open the profile -> 'More' -> Report / Block -> Pretending to be someone else.",
    },
}


def get_reporting_guidance(platform: str) -> Dict[str, str]:
    """Return official reporting link and steps for a social platform."""
    return PLATFORM_REPORTING_LINKS.get(
        (platform or "").lower(),
        {
            "label": "General Impersonation Reporting",
            "url": "",
            "instructions": "Use the platform's built-in profile report tool and preserve screenshots.",
        },
    )


def build_json_report(job_data: Dict[str, Any]) -> str:
    """Serialize a scan job into a clean, non-secret JSON evidence report."""
    results_export = []
    for item in job_data.get("results", []):
        results_export.append(
            {
                "candidate_id": item.get("candidate_id"),
                "url": item.get("url"),
                "platform": item.get("platform"),
                "handle": item.get("handle"),
                "display_name": item.get("display_name"),
                "source": item.get("source"),
                "scrape_status": item.get("scrape_status"),
                "candidate_label": item.get("candidate_label"),
                "detection_method": item.get("detection_method"),
                "risk_level": item.get("risk_level"),
                "risk_score": item.get("risk_score"),
                "confidence": item.get("confidence"),
                "review_status": item.get("review_status", "unreviewed"),
                "analyst_notes": item.get("analyst_notes", ""),
                "signals": {
                    "name_score": item.get("display_name_score"),
                    "name_match_type": item.get("name_match_type"),
                    "username_score": item.get("username_score"),
                    "username_indicator": item.get("username_indicator"),
                    "bio_score": item.get("bio_score"),
                    "image_match_score": item.get("image_match_score"),
                    "image_match_type": item.get("image_match_type"),
                    "perceptual_similarity_pct": item.get("perceptual_similarity_pct"),
                    "crop_resilient_pct": item.get("crop_resilient_pct"),
                    "facial_similarity_score": item.get("facial_similarity_score"),
                    "face_match": item.get("face_match"),
                    "face_distance": item.get("face_distance"),
                },
                "reasons": item.get("reasons", []),
                "cautions": item.get("cautions", []),
                "reporting": get_reporting_guidance(item.get("platform", "")),
            }
        )

    payload = {
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "detected_at": job_data.get("detected_at"),
        "disclaimer": (
            "This report presents automated similarity indicators and candidate labels. "
            "Scores do not prove identity or malicious intent; verify directly before reporting."
        ),
        "query": {
            "name": job_data.get("name"),
            "username": job_data.get("username"),
            "mode": job_data.get("mode"),
            "strategy": job_data.get("strategy"),
            "platforms": job_data.get("platforms", []),
            "sources_queried": job_data.get("sources_queried", []),
            "bio_provided": bool(job_data.get("bio")),
            "reference_image_provided": bool(job_data.get("uploaded_image_b64")),
        },
        "summary": job_data.get("summary")
        or {
            "total_candidates": len(results_export),
            "strong": sum(
                1 for r in results_export if r["candidate_label"] == "Strong candidate"
            ),
            "possible": sum(
                1 for r in results_export if r["candidate_label"] == "Possible candidate"
            ),
            "weak": sum(1 for r in results_export if r["candidate_label"] == "Weak candidate"),
            "no_match": sum(
                1 for r in results_export if r["candidate_label"] == "No significant match"
            ),
        },
        "candidates": results_export,
    }
    return json.dumps(payload, indent=2)


def build_html_report(job_data: Dict[str, Any]) -> str:
    """Build a standalone, XSS-safe printable HTML evidence report."""
    esc = html.escape
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sources = ", ".join(job_data.get("sources_queried", [])) or "None"
    cards = []
    for item in job_data.get("results", []):
        reasons_html = "".join(f"<li>{esc(str(r))}</li>" for r in item.get("reasons", []))
        cautions_html = "".join(f"<li>{esc(str(c))}</li>" for c in item.get("cautions", []))
        guidance = get_reporting_guidance(item.get("platform", ""))
        score_str = f"{item['risk_score']}%" if item.get("risk_score") is not None else "N/A"
        notes_line = (
            f"<p><strong>Analyst Notes:</strong> {esc(item.get('analyst_notes', ''))}</p>"
            if item.get("analyst_notes")
            else ""
        )
        raw_avatar_b64 = item.get("scraped_image_b64") or ""
        avatar_html = (
            f'<img src="data:image/jpeg;base64,{raw_avatar_b64.strip()}" alt="Candidate avatar" '
            f'style="width:56px;height:56px;border-radius:50%;object-fit:cover;border:1px solid #cbd5e1;float:right;">'
            if raw_avatar_b64 and _SAFE_B64_RE.match(raw_avatar_b64)
            else ""
        )
        cards.append(
            f"""
            <div class="card">
              {avatar_html}
              <h3>{esc(item.get('platform', '').title())} — {esc(item.get('candidate_label', 'Weak candidate'))} (Confidence: {esc(score_str)})</h3>
              <p><strong>URL:</strong> <a href="{esc(item.get('url', ''))}">{esc(item.get('url', '') or 'Direct Upload')}</a></p>
              <p><strong>Handle:</strong> {esc(item.get('handle') or 'Unknown')} | <strong>Method:</strong> {esc(item.get('detection_method', ''))} | <strong>Review:</strong> {esc(item.get('review_status', 'unreviewed'))} | <strong>Data Status:</strong> {esc(item.get('scrape_status', 'unknown'))}</p>
              <p><strong>Indicators:</strong> Name: {esc(str(item.get('display_name_score') or 'N/A'))}% | Username: {esc(str(item.get('username_score') or 'N/A'))}% | Image: {esc(str(item.get('image_match_score') or 'N/A'))}% | Facial: {esc(str(item.get('facial_similarity_score') or 'N/A'))}%</p>
              {notes_line}
              <ul>{reasons_html}</ul>
              <p class="caution"><strong>Notes:</strong></p>
              <ul>{cautions_html}</ul>
              <p><strong>Reporting Guidance:</strong> {esc(guidance['instructions'])}</p>
            </div>
            """
        )

    ref_b64 = job_data.get("uploaded_image_b64") or ""
    ref_mime = job_data.get("uploaded_image_mime") or "image/jpeg"
    if ref_mime not in {"image/jpeg", "image/png", "image/webp"}:
        ref_mime = "image/jpeg"
    ref_preview_html = (
        f'<div style="margin:12px 0;"><strong>Reference Image:</strong><br>'
        f'<img src="data:{ref_mime};base64,{ref_b64.strip()}" alt="Reference image" '
        f'style="width:68px;height:68px;border-radius:8px;object-fit:cover;border:1px solid #cbd5e1;margin-top:4px;"></div>'
        if ref_b64 and _SAFE_B64_RE.match(ref_b64)
        else ""
    )
    body_cards = "\n".join(cards) if cards else "<p>No candidate accounts found.</p>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Impersonation Investigation Report</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 32px; color: #1f2937; }}
  .disclaimer {{ background: #fef3c7; border: 1px solid #f59e0b; padding: 12px 16px; border-radius: 6px; margin-bottom: 20px; }}
  .card {{ border: 1px solid #d1d5db; border-radius: 8px; padding: 16px; margin-bottom: 16px; overflow: hidden; }}
  h1, h2 {{ color: #1b5e20; }}
  .caution {{ color: #4b5563; }}
</style>
</head>
<body>
  <h1>Social Media Impersonation Investigation Report</h1>
  <p><strong>Subject Name:</strong> {esc(job_data.get('name', ''))} | <strong>Handle:</strong> {esc(job_data.get('username') or 'N/A')} | <strong>Mode:</strong> {esc(job_data.get('mode', ''))} | <strong>Generated:</strong> {esc(generated)}</p>
  <p><strong>Sources Queried:</strong> {esc(sources)}</p>
  {ref_preview_html}
  <div class="disclaimer">
    <strong>Disclaimer:</strong> Automated similarity indicators only. High scores do not prove impersonation; verify directly before taking action.
  </div>
  {body_cards}
</body>
</html>"""
