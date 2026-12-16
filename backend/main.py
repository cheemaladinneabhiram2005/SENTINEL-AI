"""SENTINELAI FastAPI application entrypoint."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.router import router as api_router
from backend.database.seed import seed_demo_data
from database.database import SessionLocal, init_db
from database.schemas import HealthStatus


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize schema and seed baseline workspace data at startup."""
    init_db()
    db = SessionLocal()
    try:
        seed_demo_data(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="SENTINELAI API",
    version="0.1.0",
    description="AI-assisted Security Operations, VAPT, Threat Intelligence, and Governance Platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)


@app.get("/", response_model=HealthStatus, tags=["system"])
def read_root() -> HealthStatus:
    """Return service metadata."""
    return HealthStatus(status="ok")


@app.get("/health", response_model=HealthStatus, tags=["system"])
def health_check() -> HealthStatus:
    """Liveness check endpoint."""
    return HealthStatus(status="healthy")
