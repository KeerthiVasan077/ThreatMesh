from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings


class Base(DeclarativeBase):
    pass


engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    pool_pre_ping=True,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


_TSV_TRIGGER_FN_SQL = """
CREATE OR REPLACE FUNCTION update_cves_tsv() RETURNS trigger AS $$
BEGIN
    NEW.tsv := to_tsvector(
        'english',
        coalesce(NEW.id, '') || ' ' ||
        coalesce(NEW.description, '') || ' ' ||
        coalesce(NEW.cwe_ids::text, '')
    );
    RETURN NEW;
END
$$ LANGUAGE plpgsql;
"""

_TSV_TRIGGER_DROP_SQL = "DROP TRIGGER IF EXISTS trg_cves_tsv_update ON cves;"

_TSV_TRIGGER_CREATE_SQL = """
CREATE TRIGGER trg_cves_tsv_update
BEFORE INSERT OR UPDATE OF id, description, cwe_ids ON cves
FOR EACH ROW EXECUTE FUNCTION update_cves_tsv();
"""


async def init_db() -> None:
    """Idempotent Alembic-free database initialization executed on startup."""
    # Ensure ORM models are imported so metadata includes all tables.
    import app.models.models  # noqa: F401

    async with engine.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector;"))
        await conn.run_sync(Base.metadata.create_all)

        # Keep cves.tsv automatically synchronized without requiring immutable cast in GENERATED column.
        await conn.execute(text(_TSV_TRIGGER_FN_SQL))
        await conn.execute(text(_TSV_TRIGGER_DROP_SQL))
        await conn.execute(text(_TSV_TRIGGER_CREATE_SQL))

        # Required indexes per CONTRACTS.md
        await conn.execute(
            text("CREATE INDEX IF NOT EXISTS ix_cves_tsv_gin ON cves USING gin (tsv);")
        )
        await conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_cves_embedding_hnsw "
                "ON cves USING hnsw (embedding vector_cosine_ops);"
            )
        )
        await conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_cves_last_modified_at "
                "ON cves (last_modified_at);"
            )
        )
