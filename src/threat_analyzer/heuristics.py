from __future__ import annotations

from .models import (
    MitigationPlan,
    RetrievedContext,
    RiskAssessment,
    SeverityLevel,
    ThreatAnalysisRequest,
    ThreatClassification,
    ThreatType,
    ValidationResult,
)


def _collect_text(request: ThreatAnalysisRequest, context: RetrievedContext) -> str:
    parts = [request.threat_description.lower(), (request.analyst_notes or "").lower()]
    parts.extend(item.lower() for item in context.attack_patterns)
    parts.extend(item.lower() for item in context.likely_ttps)
    for event in request.network_events:
        parts.extend(
            filter(
                None,
                [
                    (event.event_description or "").lower(),
                    (event.process_name or "").lower(),
                    (event.destination_domain or "").lower(),
                    (event.raw_log or "").lower(),
                ],
            )
        )
    return " ".join(parts)


def classify_threat(request: ThreatAnalysisRequest, context: RetrievedContext) -> ThreatClassification:
    text = _collect_text(request, context)

    if any(keyword in text for keyword in ("ransomware", "encrypt", "psexec", "lateral", "smb")):
        threat_type = ThreatType.ransomware
        severity = SeverityLevel.critical
        summary = "Likely ransomware staging or lateral movement activity across Windows systems."
        indicators = ["SMB activity", "Remote service execution", "Mass file operations"]
        confidence = 0.82
    elif any(keyword in text for keyword in ("dns", "beacon", "tunnel", "callback", "c2")):
        threat_type = ThreatType.command_and_control
        severity = SeverityLevel.high
        summary = "Likely command-and-control or DNS tunneling behavior from an endpoint."
        indicators = ["Repeated unusual DNS queries", "Suspicious encoded subdomains", "Beacon-like timing"]
        confidence = 0.78
    elif any(keyword in text for keyword in ("password spray", "credential", "login failure", "mfa fatigue")):
        threat_type = ThreatType.credential_attack
        severity = SeverityLevel.high
        summary = "Likely credential attack activity with risk of account takeover."
        indicators = ["Authentication anomalies", "Repeated login failures", "Potential account targeting"]
        confidence = 0.74
    elif any(keyword in text for keyword in ("exfiltration", "large upload", "archive", "cloud storage")):
        threat_type = ThreatType.data_exfiltration
        severity = SeverityLevel.high
        summary = "Potential data staging or exfiltration behavior requiring urgent review."
        indicators = ["Unusual outbound transfer behavior", "Potential archive staging", "Sensitive data exposure risk"]
        confidence = 0.71
    else:
        threat_type = ThreatType.unknown
        severity = SeverityLevel.medium
        summary = "Suspicious activity observed, but available evidence is insufficient for precise classification."
        indicators = ["Limited evidence", "Analyst review recommended"]
        confidence = 0.52

    reasoning = [
        "The classification is based on the supplied threat description and observed network activity.",
        "Local retrieval context was used to reinforce likely ATT&CK-style behaviors.",
    ]
    if threat_type == ThreatType.unknown:
        reasoning.append("The event could be benign or incomplete without additional telemetry.")

    return ThreatClassification(
        threat_type=threat_type,
        severity=severity,
        summary=summary,
        reasoning=reasoning,
        key_indicators=indicators,
        likely_ttps=context.likely_ttps,
        confidence=confidence,
    )


def build_mitigation_plan(classification: ThreatClassification, context: RetrievedContext) -> MitigationPlan:
    immediate_actions = list(context.mitigation_playbooks[:3])
    if not immediate_actions:
        immediate_actions = ["Preserve relevant logs", "Isolate affected systems if risk increases", "Escalate to an analyst"]

    investigative_actions = [
        "Correlate endpoint, identity, and network telemetry for the affected assets.",
        "Search for matching indicators across recent logs and detections.",
        "Review related user or service account activity for abuse.",
    ]
    long_term_hardening = [
        "Tune detections for the identified behavior pattern.",
        "Update incident response playbooks and escalation guidance.",
        "Harden endpoint and network controls aligned to the observed technique.",
    ]

    return MitigationPlan(
        immediate_actions=immediate_actions,
        investigative_actions=investigative_actions,
        long_term_hardening=long_term_hardening,
        assumptions=[
            f"Threat classified as {classification.threat_type.value}.",
            "Recommendations should be reviewed by a human analyst before execution.",
        ],
    )


def score_risk(classification: ThreatClassification) -> RiskAssessment:
    score_map = {
        ThreatType.ransomware: 9.2,
        ThreatType.command_and_control: 8.1,
        ThreatType.credential_attack: 7.6,
        ThreatType.data_exfiltration: 8.4,
        ThreatType.malware: 7.4,
        ThreatType.phishing: 6.2,
        ThreatType.lateral_movement: 8.8,
        ThreatType.benign: 1.2,
        ThreatType.unknown: 5.0,
    }
    score = score_map.get(classification.threat_type, 5.0)
    return RiskAssessment(
        score=score,
        justification="The score reflects the classified threat type and estimated potential for business disruption.",
        business_impact="Potential operational disruption, security exposure, and response workload if the activity is confirmed.",
        confidence=max(0.45, min(0.9, classification.confidence - 0.03)),
    )


def validate_analysis(classification: ThreatClassification, context: RetrievedContext) -> ValidationResult:
    missing_information: list[str] = []
    unsupported_claims: list[str] = []
    consistency_notes: list[str] = []

    if not context.attack_patterns:
        missing_information.append("No retrieval match was found for the current threat description.")
    if classification.confidence < 0.6:
        missing_information.append("Confidence is modest; additional telemetry would improve reliability.")
    if classification.threat_type == ThreatType.unknown:
        consistency_notes.append("Classification remains broad because the evidence is incomplete.")

    is_valid = len(unsupported_claims) == 0
    validator_confidence = 0.8 if is_valid else 0.5

    return ValidationResult(
        is_valid=is_valid,
        unsupported_claims=unsupported_claims,
        missing_information=missing_information,
        consistency_notes=consistency_notes,
        validator_confidence=validator_confidence,
    )
