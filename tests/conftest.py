import pytest


@pytest.fixture(autouse=True)
def clean_trustseal_env(monkeypatch):
    """Tests must not depend on settings left in the developer's shell."""
    for name in ("TRUSTSEAL_DEMO", "TRUSTSEAL_API_KEY", "TRUSTSEAL_DATA_DIR", "TRUSTSEAL_PUBLIC_URL", "TRUSTSEAL_PQC"):
        monkeypatch.delenv(name, raising=False)
