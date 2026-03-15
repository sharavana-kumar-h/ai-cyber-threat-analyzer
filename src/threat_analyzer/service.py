from __future__ import annotations

from .agents import ThreatOrchestrator
from .config import settings
from .heuristics import build_mitigation_plan, classify_threat, score_risk, validate_analysis
from .models import ThreatAnalysisRequest, ThreatAnalysisResponse
from .repository import ThreatAnalysisRepository
from .retrieval import RetrievalLayer
from .scoring import compute_confidence_metrics
from .validators import derive_status


class ThreatAnalyzerService:
    def __init__(self) -> None:
        self.orchestrator = ThreatOrchestrator() if settings.openai_api_key else None
        self.retrieval = RetrievalLayer()
        self.repository = ThreatAnalysisRepository()

    def analyze(self, request: ThreatAnalysisRequest) -> ThreatAnalysisResponse:
        if self.orchestrator is not None:
            response = self.orchestrator.analyze(request)
            self.repository.save(request, response)
            return response

        context = self.retrieval.enrich(request)
        classification = classify_threat(request, context)
        mitigation = build_mitigation_plan(classification, context)
        risk = score_risk(classification)
        validation = validate_analysis(classification, context)
        evidence = list(dict.fromkeys(classification.key_indicators + context.attack_patterns + context.notes))[
            : settings.max_evidence_items
        ]
        confidence_metrics = compute_confidence_metrics(
            classification=classification,
            risk=risk,
            validation=validation,
            evidence_count=len(evidence),
        )
        response = ThreatAnalysisResponse(
            case_id=request.case_id,
            summary=classification.summary,
            classification=classification,
            mitigation=mitigation,
            risk_assessment=risk,
            validation=validation,
            retrieved_context=context,
            evidence=evidence,
            confidence_metrics=confidence_metrics,
        )
        response.status = derive_status(response)
        self.repository.save(request, response)
        return response
