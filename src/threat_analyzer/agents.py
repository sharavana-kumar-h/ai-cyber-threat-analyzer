from __future__ import annotations

import json

from pydantic import BaseModel

from .config import settings
from .models import (
    MitigationPlan,
    RetrievedContext,
    RiskAssessment,
    ThreatAnalysisRequest,
    ThreatAnalysisResponse,
    ThreatClassification,
    ValidationResult,
)
from .openai_client import OpenAIThreatClient
from .prompts import CLASSIFIER_PROMPT, MITIGATION_PROMPT, ORCHESTRATOR_PROMPT, RISK_PROMPT, VALIDATOR_PROMPT
from .retrieval import RetrievalLayer
from .scoring import compute_confidence_metrics
from .validators import derive_status


class AgentBase:
    def __init__(self, client: OpenAIThreatClient) -> None:
        self.client = client

    @staticmethod
    def _build_payload(payload: dict[str, object]) -> str:
        return json.dumps(payload, indent=2)

    def _run(
        self,
        *,
        prompt: str,
        payload: dict[str, object],
        schema: type[BaseModel],
        fast: bool = False,
    ) -> BaseModel:
        return self.client.parse_structured_output(
            prompt=prompt,
            user_input=self._build_payload(payload),
            schema=schema,
            model=settings.openai_fast_model if fast else settings.openai_model,
        )


class ThreatClassifierAgent(AgentBase):
    def analyze(self, request: ThreatAnalysisRequest, context: RetrievedContext) -> ThreatClassification:
        payload = {
            "orchestrator_instructions": ORCHESTRATOR_PROMPT.strip(),
            "threat_description": request.threat_description,
            "analyst_notes": request.analyst_notes,
            "network_events": [event.model_dump() for event in request.network_events],
            "retrieved_context": context.model_dump(),
        }
        return self._run(prompt=CLASSIFIER_PROMPT, payload=payload, schema=ThreatClassification, fast=False)


class MitigationAgent(AgentBase):
    def plan(
        self,
        request: ThreatAnalysisRequest,
        context: RetrievedContext,
        classification: ThreatClassification,
    ) -> MitigationPlan:
        payload = {
            "threat_description": request.threat_description,
            "classification": classification.model_dump(),
            "retrieved_context": context.model_dump(),
        }
        return self._run(prompt=MITIGATION_PROMPT, payload=payload, schema=MitigationPlan, fast=True)


class RiskScoringAgent(AgentBase):
    def score(
        self,
        request: ThreatAnalysisRequest,
        context: RetrievedContext,
        classification: ThreatClassification,
    ) -> RiskAssessment:
        payload = {
            "threat_description": request.threat_description,
            "organization": request.organization,
            "classification": classification.model_dump(),
            "retrieved_context": context.model_dump(),
        }
        return self._run(prompt=RISK_PROMPT, payload=payload, schema=RiskAssessment, fast=False)


class ValidationAgent(AgentBase):
    def validate(
        self,
        request: ThreatAnalysisRequest,
        context: RetrievedContext,
        classification: ThreatClassification,
        mitigation: MitigationPlan,
        risk: RiskAssessment,
    ) -> ValidationResult:
        payload = {
            "threat_description": request.threat_description,
            "network_events": [event.model_dump() for event in request.network_events],
            "retrieved_context": context.model_dump(),
            "classification": classification.model_dump(),
            "mitigation": mitigation.model_dump(),
            "risk_assessment": risk.model_dump(),
        }
        return self._run(prompt=VALIDATOR_PROMPT, payload=payload, schema=ValidationResult, fast=True)


class ThreatOrchestrator:
    def __init__(self) -> None:
        client = OpenAIThreatClient()
        self.retrieval = RetrievalLayer()
        self.classifier = ThreatClassifierAgent(client)
        self.mitigation = MitigationAgent(client)
        self.risk = RiskScoringAgent(client)
        self.validator = ValidationAgent(client)

    def analyze(self, request: ThreatAnalysisRequest) -> ThreatAnalysisResponse:
        context = self.retrieval.enrich(request)
        classification = self.classifier.analyze(request, context)
        mitigation = self.mitigation.plan(request, context, classification)
        risk = self.risk.score(request, context, classification)
        validation = self.validator.validate(request, context, classification, mitigation, risk)

        evidence = list(
            dict.fromkeys(
                classification.key_indicators
                + context.attack_patterns
                + context.notes
            )
        )[: settings.max_evidence_items]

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
        return response
