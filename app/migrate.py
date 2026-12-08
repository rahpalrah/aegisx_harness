"""Run first-time database setup and forward migrations from the Azure migration job."""

import hashlib
import os
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

MIGRATIONS = Path(__file__).resolve().parent.parent / "db"


def migrate():
    runtime = conninfo_to_dict(os.environ["RUNTIME_DATABASE_URL"])
    role = runtime["user"]
    if role != "aegisx_runtime" or not runtime.get("password"):
        raise ValueError("Expected configured aegisx_runtime credentials")
    admin = {**runtime, "user": os.environ.get("POSTGRES_ADMIN", "aegisxadmin"),
             "password": os.environ["POSTGRES_ADMIN_PASSWORD"], "connect_timeout": 10}
    with psycopg.connect(**admin) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(811231987)")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS public.aegisx_schema_migrations (
                name text PRIMARY KEY, checksum text NOT NULL
            )"""
        )
        applied = dict(conn.execute("SELECT name, checksum FROM public.aegisx_schema_migrations"))
        for migration in sorted(MIGRATIONS.glob("[0-9][0-9][0-9]_*.sql")):
            source = migration.read_text(encoding="utf-8")
            checksum = hashlib.sha256(source.encode()).hexdigest()
            if migration.name in applied:
                if applied[migration.name] != checksum:
                    raise ValueError(f"Previously applied migration changed: {migration.name}")
                continue
            if not (source.strip().startswith("BEGIN;") and source.strip().endswith("COMMIT;")):
                raise ValueError(f"Expected a transaction wrapper: {migration.name}")
            conn.execute(source.strip().removeprefix("BEGIN;").removesuffix("COMMIT;"))
            conn.execute("INSERT INTO public.aegisx_schema_migrations VALUES (%s, %s)",
                         (migration.name, checksum))
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(role)))
        conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(
            sql.Identifier(role), sql.Literal(runtime["password"])
        ))
        conn.execute("GRANT USAGE ON SCHEMA aegisx TO aegisx_runtime")
        conn.execute(
            """GRANT SELECT, INSERT ON aegisx.contracts, aegisx.incidents, aegisx.decisions,
               aegisx.workflows, aegisx.workflow_events TO aegisx_runtime"""
        )
        conn.execute("GRANT SELECT, INSERT ON aegisx.anchors, aegisx.anchor_entries TO aegisx_runtime")
        conn.execute("GRANT SELECT ON aegisx.tenants TO aegisx_runtime")
        conn.execute("GRANT INSERT ON aegisx.tenants, aegisx.api_keys TO aegisx_runtime")
        conn.execute("GRANT SELECT, INSERT, UPDATE ON aegisx.rate_limit_windows TO aegisx_runtime")
        conn.execute("GRANT SELECT ON aegisx.api_keys TO aegisx_runtime")
        conn.execute("GRANT UPDATE (status, rate_limit_per_minute) ON aegisx.tenants TO aegisx_runtime")
        conn.execute("GRANT UPDATE (last_used_at, revoked_at) ON aegisx.api_keys TO aegisx_runtime")
        conn.execute("GRANT UPDATE (status) ON aegisx.incidents TO aegisx_runtime")
        conn.execute(
            """GRANT UPDATE (revision, status, incident_status, completed_goals, pending,
               pending_expires_at)
               ON aegisx.workflows TO aegisx_runtime"""
        )
    print("AegisX schema and runtime grants ready")


if __name__ == "__main__":
    migrate()
