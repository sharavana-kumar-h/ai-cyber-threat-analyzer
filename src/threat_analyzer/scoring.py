from __future__ import annotations

from .models import RiskAssessment, ThreatClassification, ValidationResult


def compute_confidence_metrics(
    classification: ThreatClassification,
    risk: RiskAssessment,
    validation: ValidationResult,
    evidence_count: int,
) -> dict[str, float]:
    evidence_score = min(1.0, evidence_count / 6.0)
    agreement_score = (classification.confidence + risk.confidence + validation.validator_confidence) / 3.0
    validation_score = 1.0 if validation.is_valid else 0.45
    unsupported_penalty = min(0.6, len(validation.unsupported_claims) * 0.15)

    overall = max(
        0.0,
        min(
            1.0,
            (0.35 * classification.confidence)
            + (0.20 * risk.confidence)
            + (0.20 * validation.validator_confidence)
            + (0.15 * evidence_score)
            + (0.10 * validation_score)
            - unsupported_penalty,
        ),
    )

    return {
        "classification_confidence": round(classification.confidence, 3),
        "risk_confidence": round(risk.confidence, 3),
        "validator_confidence": round(validation.validator_confidence, 3),
        "evidence_coverage": round(evidence_score, 3),
        "cross_agent_agreement": round(agreement_score, 3),
        "overall_confidence": round(overall, 3),
    }
