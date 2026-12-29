"""Integration tests for the FastAPI native web application (web_app.py)."""

from fastapi.testclient import TestClient

from web_app import app


client = TestClient(app)


def test_web_index_and_security_headers():
    res = client.get("/")
    assert res.status_code == 200
    assert "Aegis-DFIR" in res.text
    assert 'id="root"' in res.text
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "SAMEORIGIN"


def test_web_health_and_state():
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    s = client.get("/api/state")
    assert s.status_code == 200
    payload = s.json()
    assert payload["total_events"] == 9
    assert len(payload["playbooks"]) > 0
    assert len(payload["graph"]["nodes"]) > 0


def test_web_xai_copilot_malware_and_reports():
    client.post("/api/scan/demo")

    xai = client.post("/api/xai/explain", json={"event_index": 0})
    assert xai.status_code == 200
    assert len(xai.json()["attributions"]) > 0

    cop = client.post("/api/copilot/ask", json={"query": "What are the top threats?"})
    assert cop.status_code == 200
    assert len(cop.json()["answer"]) > 50

    mal = client.post("/api/malware/demo")
    assert mal.status_code == 200
    assert "CRITICAL" in mal.json()["verdict"]

    for fmt in ("html", "md", "json", "playbooks_md"):
        rep = client.get(f"/api/report/{fmt}")
        assert rep.status_code == 200
        assert len(rep.text) > 100


def test_web_validation_errors():
    bad_folder = client.post("/api/scan/folder", json={"folder_path": "Z:\\definitely_nonexistent_dir_xyz"})
    assert bad_folder.status_code == 400

    bad_xai = client.post("/api/xai/explain", json={"event_index": 99999})
    assert bad_xai.status_code == 400

    bad_fmt = client.get("/api/report/xml")
    assert bad_fmt.status_code == 400
