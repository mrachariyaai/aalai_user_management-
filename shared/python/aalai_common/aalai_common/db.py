"""Database access: transactions carrying the tenant / platform scope for RLS."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection


class Database:
    def __init__(self, url: str, pool_size: int = 5):
        self.url = url
        self.engine = create_engine(url, pool_pre_ping=True, pool_size=pool_size, max_overflow=10)

    def transaction(self, *, tenant_id: str | None = None):
        """A transaction scoped to ``tenant_id`` (or to no tenant: tenant tables show zero rows).

        Cross-tenant platform scope is not available here; see ``uow.platform_unit_of_work``.
        """
        return self._transaction(tenant_id, platform_scope=False)

    @contextmanager
    def _transaction(self, tenant_id: str | None, *, platform_scope: bool) -> Iterator[Connection]:
        with self.engine.begin() as conn:
            if tenant_id is not None:
                conn.execute(text("select set_config('app.tenant_id', :t, true)"), {"t": tenant_id})
            if platform_scope:
                conn.execute(text("select set_config('app.platform_scope', 'on', true)"))
            yield conn

    def ping(self) -> bool:
        try:
            with self.engine.connect() as conn:
                conn.execute(text("select 1"))
            return True
        except Exception:
            return False

    def dispose(self) -> None:
        self.engine.dispose()
