"""AALAI audit service: ingests audit records into a hash-chained, append-only log."""
from pathlib import Path

__version__ = "0.2.0"
SERVICE_NAME = "audit"
MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"
