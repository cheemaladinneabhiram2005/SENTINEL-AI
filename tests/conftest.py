"""Shared pytest fixtures creating an isolated temporary SQLite database per test session."""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEST_DB_PATH = Path("test_sentinelai.db")
os.environ["DATABASE_URL"] = f"sqlite:///./{TEST_DB_PATH}"
os.environ["REPORTS_DIR"] = "test_reports"

from backend.main import app  # noqa: E402
from backend.database.seed import seed_demo_data  # noqa: E402
from database.database import SessionLocal, engine, init_db  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    init_db()
    db = SessionLocal()
    try:
        seed_demo_data(db)
    finally:
        db.close()
    yield
    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    reports_dir = Path("test_reports")
    if reports_dir.exists():
        for child in reports_dir.iterdir():
            child.unlink()
        reports_dir.rmdir()


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)
