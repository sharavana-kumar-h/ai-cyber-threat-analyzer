from __future__ import annotations

import csv
import json
from io import StringIO

from .models import NetworkEvent, ThreatAnalysisRequest


def parse_uploaded_payload(filename: str, content: bytes) -> ThreatAnalysisRequest:
    lowered_name = filename.lower()
    text = content.decode("utf-8")

    if lowered_name.endswith(".json"):
        payload = json.loads(text)
        return ThreatAnalysisRequest.model_validate(payload)

    if lowered_name.endswith(".csv"):
        return _parse_csv_payload(text)

    raise ValueError("Unsupported file type. Use .json or .csv.")


def _parse_csv_payload(text: str) -> ThreatAnalysisRequest:
    reader = csv.DictReader(StringIO(text))
    rows = list(reader)
    if not rows:
        raise ValueError("CSV file is empty.")

    case_id = rows[0].get("case_id") or "uploaded-case"
    organization = rows[0].get("organization") or None
    analyst_notes = rows[0].get("analyst_notes") or None
    threat_description = rows[0].get("threat_description") or "Uploaded network activity for analysis."

    events: list[NetworkEvent] = []
    for row in rows:
        events.append(
            NetworkEvent(
                timestamp=row.get("timestamp") or None,
                source_ip=row.get("source_ip") or None,
                destination_ip=row.get("destination_ip") or None,
                destination_domain=row.get("destination_domain") or None,
                protocol=row.get("protocol") or None,
                destination_port=_to_int(row.get("destination_port")),
                action=row.get("action") or None,
                bytes_sent=_to_int(row.get("bytes_sent")),
                bytes_received=_to_int(row.get("bytes_received")),
                user=row.get("user") or None,
                process_name=row.get("process_name") or None,
                event_description=row.get("event_description") or None,
                raw_log=row.get("raw_log") or None,
            )
        )

    return ThreatAnalysisRequest(
        case_id=case_id,
        organization=organization,
        analyst_notes=analyst_notes,
        threat_description=threat_description,
        network_events=events,
    )


def _to_int(value: str | None) -> int | None:
    if value in (None, ""):
        return None
    return int(value)
