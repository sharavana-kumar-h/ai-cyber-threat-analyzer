from __future__ import annotations

from io import BytesIO

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from .models import ThreatAnalysisRequest, ThreatAnalysisResponse


def build_markdown_report(request: ThreatAnalysisRequest, response: ThreatAnalysisResponse) -> str:
    evidence = "\n".join(f"- {item}" for item in response.evidence) or "- None"
    immediate_actions = "\n".join(f"- {item}" for item in response.mitigation.immediate_actions) or "- None"
    investigative_actions = "\n".join(f"- {item}" for item in response.mitigation.investigative_actions) or "- None"
    hardening_actions = "\n".join(f"- {item}" for item in response.mitigation.long_term_hardening) or "- None"
    reasoning = "\n".join(f"- {item}" for item in response.classification.reasoning) or "- None"
    missing_information = "\n".join(f"- {item}" for item in response.validation.missing_information) or "- None"

    return f"""# Threat Analysis Report

## Case

- Case ID: {response.case_id}
- Organization: {request.organization or "Unknown"}
- Status: {response.status}

## Executive Summary

{response.summary}

## Threat Classification

- Threat type: {response.classification.threat_type.value}
- Severity: {response.classification.severity.value}
- Classification confidence: {response.classification.confidence:.2f}

## Risk Assessment

- Risk score: {response.risk_assessment.score:.1f}/10
- Risk confidence: {response.risk_assessment.confidence:.2f}
- Business impact: {response.risk_assessment.business_impact}
- Justification: {response.risk_assessment.justification}

## Evidence

{evidence}

## Analyst Reasoning

{reasoning}

## Mitigation

### Immediate Actions

{immediate_actions}

### Investigative Actions

{investigative_actions}

### Long-Term Hardening

{hardening_actions}

## Validation

- Valid: {response.validation.is_valid}
- Validator confidence: {response.validation.validator_confidence:.2f}
- Missing information:

{missing_information}
"""


def build_pdf_report(request: ThreatAnalysisRequest, response: ThreatAnalysisResponse) -> bytes:
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=48,
        rightMargin=48,
        topMargin=48,
        bottomMargin=48,
    )
    styles = getSampleStyleSheet()

    story = [
        Paragraph("Threat Analysis Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Case ID: {response.case_id}", styles["Heading2"]),
        Paragraph(f"Organization: {request.organization or 'Unknown'}", styles["Normal"]),
        Paragraph(f"Status: {response.status}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("Executive Summary", styles["Heading2"]),
        Paragraph(response.summary, styles["BodyText"]),
        Spacer(1, 12),
        Paragraph("Threat Classification", styles["Heading2"]),
        Paragraph(f"Threat type: {response.classification.threat_type.value}", styles["BodyText"]),
        Paragraph(f"Severity: {response.classification.severity.value}", styles["BodyText"]),
        Paragraph(f"Classification confidence: {response.classification.confidence:.2f}", styles["BodyText"]),
        Spacer(1, 12),
        Paragraph("Risk Assessment", styles["Heading2"]),
        Paragraph(f"Risk score: {response.risk_assessment.score:.1f}/10", styles["BodyText"]),
        Paragraph(f"Business impact: {response.risk_assessment.business_impact}", styles["BodyText"]),
        Paragraph(f"Justification: {response.risk_assessment.justification}", styles["BodyText"]),
        Spacer(1, 12),
        Paragraph("Evidence", styles["Heading2"]),
    ]

    evidence_items = response.evidence or ["None"]
    for item in evidence_items:
        story.append(Paragraph(f"- {item}", styles["BodyText"]))

    story.extend(
        [
            Spacer(1, 12),
            Paragraph("Immediate Actions", styles["Heading2"]),
        ]
    )
    for item in response.mitigation.immediate_actions or ["None"]:
        story.append(Paragraph(f"- {item}", styles["BodyText"]))

    story.extend(
        [
            Spacer(1, 12),
            Paragraph("Investigative Actions", styles["Heading2"]),
        ]
    )
    for item in response.mitigation.investigative_actions or ["None"]:
        story.append(Paragraph(f"- {item}", styles["BodyText"]))

    story.extend(
        [
            Spacer(1, 12),
            Paragraph("Validation", styles["Heading2"]),
            Paragraph(f"Valid: {response.validation.is_valid}", styles["BodyText"]),
            Paragraph(f"Validator confidence: {response.validation.validator_confidence:.2f}", styles["BodyText"]),
        ]
    )

    for item in response.validation.missing_information or ["None"]:
        story.append(Paragraph(f"- {item}", styles["BodyText"]))

    document.build(story)
    return buffer.getvalue()
