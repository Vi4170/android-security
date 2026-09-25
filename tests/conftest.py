import pytest

from android_security_lab import config


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """Tests never touch the real data/ directory."""
    monkeypatch.setenv(config.DATA_ENV, str(tmp_path / "data"))
    return tmp_path / "data"
