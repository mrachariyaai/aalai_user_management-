"""AALAI events service: stores CloudEvents and delivers them to subscribing services."""
from pathlib import Path

__version__ = "0.1.0"
SERVICE_NAME = "events"
MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"
