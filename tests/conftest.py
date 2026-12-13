import pytest


@pytest.fixture(autouse=True)
def isolated_local_state(tmp_path, monkeypatch):
    monkeypatch.setenv("TI_MCP_CACHE_PATH", str(tmp_path / "state.sqlite3"))
