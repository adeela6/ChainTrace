from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_site_is_served_and_unknown_paths_stay_404(tmp_path, monkeypatch):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<h1>ChainTrace</h1>", encoding="utf-8")
    monkeypatch.setattr("app.main.STATIC_DIR", site)
    settings = Settings(
        _env_file=None,
        CHAINTRACE_MASTER_KEY=Fernet.generate_key().decode(),
        DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        STORAGE_DIR=str(tmp_path / "storage" / "evidence"),
    )
    client = TestClient(create_app(settings))

    assert "ChainTrace" in client.get("/").text
    assert client.get("/api/v1/auth/me").status_code == 401  # API routes win over the site
    for response in (client.get("/api/v1/nope"), client.post("/api/v1/nope")):
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "NOT_FOUND"