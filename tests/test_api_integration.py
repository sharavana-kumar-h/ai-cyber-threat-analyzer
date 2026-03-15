from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def create_test_client(monkeypatch, tmp_path: Path) -> TestClient:
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("THREAT_ANALYZER_DB_PATH", str(tmp_path / "integration.db"))
    monkeypatch.setenv("THREAT_ANALYZER_REQUIRE_AUTH", "true")
    monkeypatch.setenv("THREAT_ANALYZER_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("THREAT_ANALYZER_ADMIN_PASSWORD", "change-me-now")
    monkeypatch.setenv("THREAT_ANALYZER_ADMIN_FULL_NAME", "Platform Admin")
    monkeypatch.setenv(
        "THREAT_ANALYZER_JWT_SECRET",
        "integration-test-secret-at-least-32-characters-long",
    )

    module_order = [
        "threat_analyzer.config",
        "threat_analyzer.database",
        "threat_analyzer.migrations",
        "threat_analyzer.models",
        "threat_analyzer.security",
        "threat_analyzer.repository",
        "threat_analyzer.auth",
        "threat_analyzer.retrieval",
        "threat_analyzer.scoring",
        "threat_analyzer.validators",
        "threat_analyzer.heuristics",
        "threat_analyzer.agents",
        "threat_analyzer.service",
        "threat_analyzer.reports",
        "threat_analyzer.parsers",
        "threat_analyzer.main",
    ]

    for module_name in module_order:
        if module_name in sys.modules:
            importlib.reload(sys.modules[module_name])
        else:
            importlib.import_module(module_name)

    main_module = sys.modules["threat_analyzer.main"]
    return TestClient(main_module.app)


def test_full_api_flow(monkeypatch, tmp_path: Path) -> None:
    client = create_test_client(monkeypatch, tmp_path)

    admin_login = client.post("/auth/login", json={"username": "admin", "password": "change-me-now"})
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["token"]

    register = client.post(
        "/auth/register",
        json={"full_name": "Analyst Test", "username": "analyst_api", "password": "strong-pass-123"},
    )
    assert register.status_code == 200
    analyst_token = register.json()["token"]
    analyst_user_id = register.json()["user"]["user_id"]

    me = client.get("/auth/me", headers={"Authorization": f"Bearer {analyst_token}"})
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"

    sample_path = Path(__file__).resolve().parents[1] / "samples" / "suspicious_dns_log.json"
    payload = json.loads(sample_path.read_text(encoding="utf-8"))
    analysis = client.post("/analyze", json=payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert analysis.status_code == 200
    assert analysis.json()["status"] == "complete"

    cases = client.get("/cases", headers={"Authorization": f"Bearer {analyst_token}"})
    assert cases.status_code == 200
    assert len(cases.json()) >= 1

    case_id = analysis.json()["case_id"]
    comment = client.post(
        f"/cases/{case_id}/comments",
        json={"body": "Escalated for DNS beacon review."},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert comment.status_code == 200
    assert comment.json()["author"] == "Analyst Test"

    markdown_report = client.get(
        f"/cases/{case_id}/report",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert markdown_report.status_code == 200
    assert "# Threat Analysis Report" in markdown_report.text

    pdf_report = client.get(
        f"/cases/{case_id}/report.pdf",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert pdf_report.status_code == 200
    assert pdf_report.headers["content-type"] == "application/pdf"

    role_update = client.patch(
        f"/admin/users/{analyst_user_id}/role",
        json={"role": "admin"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert role_update.status_code == 200
    assert role_update.json()["role"] == "admin"

    logout = client.post("/auth/logout", headers={"Authorization": f"Bearer {analyst_token}"})
    assert logout.status_code == 200
    blocked = client.get("/auth/me", headers={"Authorization": f"Bearer {analyst_token}"})
    assert blocked.status_code == 401


def test_upload_and_admin_delete(monkeypatch, tmp_path: Path) -> None:
    client = create_test_client(monkeypatch, tmp_path)

    admin_login = client.post("/auth/login", json={"username": "admin", "password": "change-me-now"})
    admin_token = admin_login.json()["token"]

    register = client.post(
        "/auth/register",
        json={"full_name": "Upload Analyst", "username": "analyst_upload", "password": "strong-pass-123"},
    )
    analyst_token = register.json()["token"]

    sample_path = Path(__file__).resolve().parents[1] / "samples" / "ransomware_lateral_movement.json"
    with sample_path.open("rb") as handle:
        upload = client.post(
            "/upload",
            files={"file": ("ransomware_lateral_movement.json", handle, "application/json")},
            headers={"Authorization": f"Bearer {analyst_token}"},
        )

    assert upload.status_code == 200
    assert upload.json()["classification"]["threat_type"] == "ransomware"

    case_id = upload.json()["case_id"]
    deleted = client.delete(f"/cases/{case_id}", headers={"Authorization": f"Bearer {admin_token}"})
    assert deleted.status_code == 200

    missing = client.get(f"/cases/{case_id}", headers={"Authorization": f"Bearer {admin_token}"})
    assert missing.status_code == 404
