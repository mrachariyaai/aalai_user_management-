"""AALAI authentication service: signing keys, sessions, access and refresh tokens, OTP sign-in."""
from pathlib import Path

__version__ = "0.1.0"
SERVICE_NAME = "authentication"
MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"
