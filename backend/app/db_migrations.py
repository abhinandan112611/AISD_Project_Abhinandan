"""
Run Alembic migrations programmatically (used at application startup).

A database created earlier by Base.metadata.create_all has the original
tables but no `alembic_version` table. Such a database is stamped at the
baseline revision first, so only the newer migrations are applied and
existing data is kept.
"""

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect

from app.database import engine


logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[1]
BASELINE_REVISION = "0001_baseline"


def _alembic_config(connection) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["connection"] = connection
    cfg.attributes["configure_logger"] = False
    return cfg


def run_migrations() -> None:
    """Bring the database schema up to the latest migration."""
    with engine.begin() as connection:
        tables = set(inspect(connection).get_table_names())
        cfg = _alembic_config(connection)

        if "alembic_version" not in tables and "users" in tables:
            logger.info("DB MIGRATION | stamping existing schema at %s", BASELINE_REVISION)
            command.stamp(cfg, BASELINE_REVISION)

        command.upgrade(cfg, "head")

    logger.info("DB MIGRATION | schema is up to date")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    run_migrations()
