"""AALAI identity service: identities, DIDs, DID documents and pseudonyms."""
from pathlib import Path

__version__ = "0.5.0"
SERVICE_NAME = "identity"
MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "migrations"
