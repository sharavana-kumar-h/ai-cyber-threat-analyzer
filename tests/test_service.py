from pathlib import Path

from threat_analyzer.database import Database
from threat_analyzer.models import ThreatAnalysisRequest
from threat_analyzer.migrations import get_migration_state
from threat_analyzer.parsers import parse_uploaded_payload
from threat_analyzer.reports import build_markdown_report, build_pdf_report
from threat_analyzer.repository import ThreatAnalysisRepository
from threat_analyzer.retrieval import RetrievalLayer
from threat_analyzer.models import UserRole
from threat_analyzer.security import create_access_token, decode_access_token, hash_password, verify_password
from threat_analyzer.service import ThreatAnalyzerService


def test_retrieval_matches_dns_patterns() -> None:
    request = ThreatAnalysisRequest.model_validate(
        {
            "case_id": "test-001",
            "threat_description": "Repeated DNS beaconing to encoded subdomains from a workstation.",
            "network_events": [
                {
                    "protocol": "DNS",
                    "destination_domain": "abc123.example-sync.net",
                    "event_description": "Beacon-like DNS activity",
                }
            ],
        }
    )

    context = RetrievalLayer().enrich(request)

    assert "Suspicious DNS beaconing" in context.attack_patterns
    assert any("DNS" in ttp for ttp in context.likely_ttps)


def test_service_uses_fallback_without_api_key() -> None:
    request = ThreatAnalysisRequest.model_validate(
        {
            "case_id": "test-002",
            "threat_description": "SMB service execution and encryption activity suggest ransomware staging.",
            "network_events": [
                {
                    "protocol": "SMB",
                    "process_name": "psexec.exe",
                    "event_description": "Remote service execution followed by burst writes",
                }
            ],
        }
    )

    response = ThreatAnalyzerService().analyze(request)

    assert response.case_id == "test-002"
    assert response.classification.threat_type.value == "ransomware"
    assert response.risk_assessment.score >= 8.0
    assert "overall_confidence" in response.confidence_metrics


def test_repository_persists_saved_analysis(tmp_path: Path) -> None:
    request = ThreatAnalysisRequest.model_validate(
        {
            "case_id": "test-003",
            "threat_description": "Repeated DNS callbacks from a suspicious process.",
            "network_events": [
                {
                    "protocol": "DNS",
                    "process_name": "powershell.exe",
                    "event_description": "Beaconing behavior observed",
                }
            ],
        }
    )

    service = ThreatAnalyzerService()
    service.repository = ThreatAnalysisRepository(str(tmp_path / "threats.db"))
    response = service.analyze(request)

    records = service.repository.list_cases()
    assert records[0].case_id == "test-003"

    saved_request, saved_response = service.repository.get_case("test-003")
    assert saved_request.case_id == "test-003"
    assert saved_response.summary == response.summary


def test_markdown_report_contains_key_sections(tmp_path: Path) -> None:
    request = ThreatAnalysisRequest.model_validate(
        {
            "case_id": "test-004",
            "organization": "Example Org",
            "threat_description": "Possible ransomware activity over SMB.",
            "network_events": [{"protocol": "SMB", "process_name": "psexec.exe"}],
        }
    )

    service = ThreatAnalyzerService()
    service.repository = ThreatAnalysisRepository(str(tmp_path / "reports.db"))
    response = service.analyze(request)
    report = build_markdown_report(request, response)

    assert "# Threat Analysis Report" in report
    assert "## Risk Assessment" in report
    assert "test-004" in report


def test_csv_upload_parser_builds_request() -> None:
    content = """case_id,organization,threat_description,protocol,process_name,event_description
upload-001,Example Org,Suspicious DNS activity,DNS,powershell.exe,Repeated queries to rare domain
"""
    request = parse_uploaded_payload("events.csv", content.encode("utf-8"))

    assert request.case_id == "upload-001"
    assert request.organization == "Example Org"
    assert request.network_events[0].protocol == "DNS"


def test_repository_comments_round_trip(tmp_path: Path) -> None:
    repository = ThreatAnalysisRepository(str(tmp_path / "comments.db"))
    request = ThreatAnalysisRequest.model_validate(
        {
            "case_id": "test-005",
            "threat_description": "Credential attack signals observed.",
            "network_events": [],
        }
    )
    service = ThreatAnalyzerService()
    service.repository = repository
    service.analyze(request)

    repository.add_comment("test-005", "Analyst A", "Escalated to identity team for review.")
    comments = repository.list_comments("test-005")

    assert comments[0]["author"] == "Analyst A"
    assert "identity team" in comments[0]["body"]


def test_pdf_report_generation_returns_bytes(tmp_path: Path) -> None:
    request = ThreatAnalysisRequest.model_validate(
        {
            "case_id": "test-006",
            "organization": "Example Org",
            "threat_description": "DNS tunneling suspicion from a workstation.",
            "network_events": [{"protocol": "DNS", "process_name": "powershell.exe"}],
        }
    )
    service = ThreatAnalyzerService()
    service.repository = ThreatAnalysisRepository(str(tmp_path / "pdf.db"))
    response = service.analyze(request)

    pdf = build_pdf_report(request, response)

    assert isinstance(pdf, bytes)
    assert len(pdf) > 100


def test_password_hashing_round_trip() -> None:
    stored = hash_password("example-password")
    assert verify_password("example-password", stored) is True
    assert verify_password("wrong-password", stored) is False


def test_jwt_round_trip_and_revocation(tmp_path: Path) -> None:
    repository = ThreatAnalysisRepository(str(tmp_path / "users.db"))
    user = repository.create_user("analyst1", "Analyst One", hash_password("example-password"))
    token = create_access_token(user)
    payload = decode_access_token(token)

    assert payload["username"] == "analyst1"
    assert repository.is_token_revoked(str(payload["jti"])) is False

    repository.revoke_token(str(payload["jti"]))

    assert repository.is_token_revoked(str(payload["jti"])) is True


def test_admin_can_update_user_role_in_repository(tmp_path: Path) -> None:
    repository = ThreatAnalysisRepository(str(tmp_path / "roles.db"))
    user = repository.create_user("analyst2", "Analyst Two", hash_password("example-password"))

    updated = repository.update_user_role(user.user_id, UserRole.admin)

    assert updated.role == UserRole.admin


def test_migrations_are_applied_on_repository_init(tmp_path: Path) -> None:
    db_path = tmp_path / "migrations.db"
    ThreatAnalysisRepository(str(db_path))

    applied = get_migration_state(Database(db_path=str(db_path)))

    assert "001_initial_schema" in applied
    assert "002_roles_and_jwt_revocation" in applied
