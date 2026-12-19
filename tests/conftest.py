import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from tocsin.api import create_app  # noqa: E402
from tocsin.clock import ManualClock  # noqa: E402
from tocsin.config import Settings  # noqa: E402
from tocsin.db import Database  # noqa: E402
from tocsin.service import Service  # noqa: E402

BASE_NOW = 1_800_000_000.0
TEST_SECRET = "test-webhook-secret"


def make_service(tmp_path, clock=None, **overrides):
    clock = clock or ManualClock(BASE_NOW)
    params = dict(
        db_path=str(tmp_path / "tocsin.db"),
        token_file=str(tmp_path / "admin.token"),
        start_workers=False,
        webhook_secret=TEST_SECRET,
    )
    params.update(overrides)
    settings = Settings(**params)
    db = Database(settings.db_path)
    svc = Service(db, clock=clock, settings=settings)
    return SimpleNamespace(db=db, svc=svc, clock=clock, settings=settings, tmp=tmp_path, db_path=settings.db_path)


@pytest.fixture
def box(tmp_path):
    b = make_service(tmp_path)
    yield b
    b.db.close()


@pytest.fixture
def env(tmp_path):
    clock = ManualClock(BASE_NOW)
    settings = Settings(
        db_path=str(tmp_path / "tocsin.db"),
        token_file=str(tmp_path / "admin.token"),
        start_workers=False,
        webhook_secret=TEST_SECRET,
    )
    app = create_app(settings=settings, clock=clock)
    with TestClient(app) as client:
        token = (tmp_path / "admin.token").read_text(encoding="utf-8").strip()
        yield SimpleNamespace(
            client=client, app=app, clock=clock, token=token, db=app.state.db, svc=app.state.svc,
            settings=settings, tmp=tmp_path, base="http://testserver", db_path=settings.db_path,
        )
    app.state.db.close()
