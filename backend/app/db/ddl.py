"""Schema statements that are safe to send on every start."""

import re

from sqlalchemy import text


def already_applied(conn, statement: str) -> bool:
    """Whether a schema statement has nothing left to do.

    Even with IF NOT EXISTS, ALTER TABLE waits until no transaction uses the
    table, and everyone else then waits behind it. A long scan would hold up a
    restart, so statements that are already done are not sent.
    """
    if conn.dialect.name != "postgresql":
        return False

    def one(sql: str, **params):
        return conn.execute(text(sql), params).scalar()

    sql = " ".join(statement.split())
    if m := re.match(r"ALTER TABLE (\S+) ADD COLUMN IF NOT EXISTS (\w+) (?!.*ADD COLUMN)", sql, re.I):
        return bool(one("SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:t) "
                        "AND attname = :c AND NOT attisdropped", t=m[1], c=m[2].lower()))
    if m := re.fullmatch(r"ALTER TABLE (\S+) ALTER COLUMN (\w+) DROP NOT NULL", sql, re.I):
        return bool(one("SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:t) "
                        "AND attname = :c AND NOT attnotnull", t=m[1], c=m[2].lower()))
    if m := re.fullmatch(r"ALTER TABLE (\S+) DROP CONSTRAINT IF EXISTS (\w+)", sql, re.I):
        return bool(one("SELECT to_regclass(:t) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_constraint "
                        "WHERE conrelid = to_regclass(:t) AND conname = :c)", t=m[1], c=m[2].lower()))
    if m := re.match(r"CREATE (?:UNIQUE )?INDEX IF NOT EXISTS (\w+) ON (\w+(?:\.\w+)?)", sql, re.I):
        return bool(one("SELECT 1 FROM pg_index x JOIN pg_class c ON c.oid = x.indexrelid "
                        "WHERE x.indrelid = to_regclass(:t) AND c.relname = :i", t=m[2], i=m[1].lower()))
    return False


def run_ddl(conn, statement: str) -> None:
    if not already_applied(conn, statement):
        conn.execute(text(statement))
