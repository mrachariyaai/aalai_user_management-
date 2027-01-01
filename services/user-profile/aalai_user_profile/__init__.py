"""AALAI user-profile service: a person's account data and preferences."""
from pathlib import Path

__version__ = "0.5.1"
SERVICE_NAME = "user-profile"
MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"
