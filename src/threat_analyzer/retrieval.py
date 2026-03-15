from __future__ import annotations

from dataclasses import dataclass

from .models import RetrievedContext, ThreatAnalysisRequest


@dataclass(slots=True)
class RetrievalRule:
    keywords: tuple[str, ...]
    attack_patterns: tuple[str, ...]
    ttps: tuple[str, ...]
    playbooks: tuple[str, ...]
    notes: tuple[str, ...]


RETRIEVAL_RULES: tuple[RetrievalRule, ...] = (
    RetrievalRule(
        keywords=("dns", "beacon", "tunnel", "c2", "callback"),
        attack_patterns=("Suspicious DNS beaconing", "Command-and-control over DNS"),
        ttps=("T1071.004 Application Layer Protocol: DNS", "T1095 Non-Application Layer Protocol"),
        playbooks=("Block malicious domains", "Isolate endpoint", "Inspect EDR telemetry for follow-on execution"),
        notes=("Look for regular intervals, long FQDNs, and unusual resolver patterns.",),
    ),
    RetrievalRule(
        keywords=("ransomware", "smb", "psexec", "lateral", "encryption"),
        attack_patterns=("Ransomware staging", "Lateral movement via remote service execution"),
        ttps=("T1021 Remote Services", "T1569.002 Service Execution", "T1486 Data Encrypted for Impact"),
        playbooks=("Disable compromised accounts", "Segment affected hosts", "Preserve forensic images"),
        notes=("Correlate with privilege escalation and rapid host-to-host spread.",),
    ),
    RetrievalRule(
        keywords=("credential", "password spray", "brute force", "mfa fatigue", "login failure"),
        attack_patterns=("Credential attack activity", "Possible account takeover"),
        ttps=("T1110 Brute Force", "T1078 Valid Accounts"),
        playbooks=("Reset credentials", "Enforce MFA", "Review identity provider logs"),
        notes=("Check for impossible travel, user-agent anomalies, and repeat login attempts.",),
    ),
    RetrievalRule(
        keywords=("exfiltration", "large upload", "archive", "cloud storage", "dropbox"),
        attack_patterns=("Potential data staging/exfiltration",),
        ttps=("T1041 Exfiltration Over C2 Channel", "T1567 Exfiltration Over Web Service"),
        playbooks=("Restrict outbound transfers", "Review DLP events", "Identify impacted datasets"),
        notes=("Validate data volume spikes and unusual destinations before concluding exfiltration.",),
    ),
)


class RetrievalLayer:
    def enrich(self, request: ThreatAnalysisRequest) -> RetrievedContext:
        haystack_parts = [request.threat_description.lower(), (request.analyst_notes or "").lower()]
        for event in request.network_events:
            haystack_parts.extend(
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
        haystack = " ".join(haystack_parts)

        attack_patterns: list[str] = []
        likely_ttps: list[str] = []
        mitigation_playbooks: list[str] = []
        notes: list[str] = []

        for rule in RETRIEVAL_RULES:
            if any(keyword in haystack for keyword in rule.keywords):
                attack_patterns.extend(rule.attack_patterns)
                likely_ttps.extend(rule.ttps)
                mitigation_playbooks.extend(rule.playbooks)
                notes.extend(rule.notes)

        if not attack_patterns:
            notes.append("No strong rule-based retrieval match was found; rely more heavily on analyst review.")

        return RetrievedContext(
            attack_patterns=sorted(set(attack_patterns)),
            likely_ttps=sorted(set(likely_ttps)),
            mitigation_playbooks=sorted(set(mitigation_playbooks)),
            notes=sorted(set(notes)),
        )
