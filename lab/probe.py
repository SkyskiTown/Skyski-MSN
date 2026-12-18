"""Run only in a disposable, isolated Docker network. No protocol listeners."""
import argparse
import importlib
import os
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("imports", "db"))
    args = parser.parse_args()
    root = Path("/candidate")
    os.chdir(root)
    sys.path.insert(0, str(root))
    import settings
    import sqlalchemy as sa
    disabled = (
        "ENABLE_INS", "ENABLE_ADMIN", "ENABLE_FRONT_YMSG", "ENABLE_FRONT_IRC",
        "ENABLE_FRONT_IRC_SSL", "ENABLE_FRONT_OSCAR", "ENABLE_FRONT_ICQ", "ENABLE_FRONT_TOC",
        "ENABLE_FRONT_MSIM", "ENABLE_NAT_RELAY", "FORCE_HOSTS_UPDATE", "STRESS_TEST_ACTIVE",
        "ICQ_DIRECT_CONNECTIONS", "DEBUG", "DEBUG_FULL", "DEBUG_LOG_SQL_QUERIES",
    )
    if not settings.ENABLE_FRONT_MSN or any(getattr(settings, name) for name in disabled):
        raise RuntimeError("Not the expected isolated lab profile")
    for name, expected in (("DB", "azul_lab"), ("STATS_DB", "azul_stats")):
        url = sa.engine.make_url(getattr(settings, name))
        if url.drivername != "mysql+pymysql" or url.host != "db" or url.port != 3306 or url.database != expected:
            raise RuntimeError("Unexpected database endpoint")
    modules = (
        "run_all", "core.http", "front.msn", "front.msn.msnp_dp", "front.msn.msnp_ns",
        "front.msn.msnp_sb", "front.msn.http.appdirectory", "front.msn.http.abservice",
        "front.msn.http.gateway", "front.msn.http.other", "front.msn.http.schematizedstore",
        "front.msn.http.sharingservice", "script.dbcreate",
    )
    for name in modules:
        imported = importlib.import_module(name)
        if not Path(imported.__file__).resolve().is_relative_to(root):
            raise RuntimeError(f"Unexpected module source: {name}")
    if "brutus" in sys.modules or "insclient" in sys.modules:
        raise RuntimeError("Missing optional dependency was actually imported")
    print("Actual AZUL import checks passed; no listeners started.")
    if args.mode == "db":
        from core import db, stats
        from core.conn import Conn
        from script.dbcreate import create_dbs
        create_dbs()
        create_dbs()
        if db.ensure_schema(db.engine):
            raise RuntimeError("Fresh database unexpectedly required additional migration")
        user_tables = set(sa.inspect(db.engine).get_table_names())
        stats_engine = Conn(settings.STATS_DB).engine
        stats_tables = set(sa.inspect(stats_engine).get_table_names())
        if not set(db.Base.metadata.tables).issubset(user_tables):
            raise RuntimeError("Missing AZUL database tables")
        if not set(stats.Base.metadata.tables).issubset(stats_tables):
            raise RuntimeError("Missing statistics tables")
        with db.engine.connect() as conn:
            count = conn.execute(sa.select(sa.func.count()).select_from(db.User.__table__)).scalar_one()
        if count != 0:
            raise RuntimeError("Disposable database is not empty")
        print(f"Actual MariaDB schema initialized twice: {len(user_tables)} user tables, {len(stats_tables)} stats tables; zero accounts.")


if __name__ == "__main__":
    main()
