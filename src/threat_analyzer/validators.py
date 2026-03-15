from __future__ import annotations

from .models import ThreatAnalysisResponse


def derive_status(response: ThreatAnalysisResponse) -> str:
    overall_confidence = response.confidence_metrics.get("overall_confidence", 0.0)
    if not response.validation.is_valid or overall_confidence < 0.6:
        return "needs_review"
    return "complete"
