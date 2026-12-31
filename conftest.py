"""Repo-wide test fixtures."""
import pytest

from aalai_common.testing import TempPostgres


@pytest.fixture(scope="session")
def pg(tmp_path_factory):
    """A throwaway PostgreSQL cluster for this test session (never the shared server)."""
    cluster = TempPostgres.start(tmp_path_factory.mktemp("pg"))
    yield cluster
    cluster.stop()
