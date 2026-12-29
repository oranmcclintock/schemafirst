"""
profiler.py
===========
Deterministic Read-Only Profiler & Shadow FK Engine (v2.3.0).
Features:
  - Dialect-agnostic read-only schema reflection (PostgreSQL, MSSQL, Oracle, SQLite)
  - Safe credential & query-param masking with sqlalchemy.engine.make_url
  - Bounded memory sampling with SQLAlchemy Core
  - In-database SQL pushdown for dangling foreign key checks (anti-OOM)
  - Empirical Shadow Foreign Key inference engine
  - AWS DMS CDC replication blocker audit
  - Mathematical readiness scoring and remediation effort estimation
  - Emits profile.json strictly adhering to SchemaFirst v2.3.0 Data Contract
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import networkx as nx
import sqlalchemy as sa
from sqlalchemy import func, inspect, select

import flaw_catalog as fc

_CODE_PREFIX_RE = re.compile(r"^([A-Za-z]{2,10}[-_/])[A-Za-z0-9]")


SAFE_QUERY_KEYS = frozenset({"sslmode", "application_name", "connect_timeout"})


def mask_db_url(db_url: str, redact_target: bool = False) -> str:
    """
    Safely masks passwords and non-allowlisted query parameters in database URLs.
    When redact_target=True, also strips internal hostnames, ports, usernames, and DB names.
    """
    try:
        url_obj = sa.engine.make_url(db_url)
        if redact_target:
            backend = url_obj.get_backend_name()
            if backend == "sqlite":
                return "sqlite:///[redacted]"
            return f"{backend}://[redacted]"

        if url_obj.query:
            redacted_query: dict[str, Any] = {}
            for k, v in url_obj.query.items():
                if k.lower() in SAFE_QUERY_KEYS:
                    redacted_query[k] = v
                elif isinstance(v, (list, tuple)):
                    redacted_query[k] = ["***" for _ in v]
                else:
                    redacted_query[k] = "***"
            url_obj = url_obj.set(query=redacted_query)
        rendered = url_obj.render_as_string(hide_password=True)
        return rendered.replace("%2A%2A%2A", "***")
    except (sa.exc.ArgumentError, ValueError):
        if redact_target:
            scheme = db_url.split("://", 1)[0] if "://" in db_url else "db"
            return f"{scheme}://[redacted]"
        masked = re.sub(r":([^/@:]+)@", ":***@", db_url)
        masked = re.sub(r"([?&][^=&]+=)[^&]+", lambda m: m.group(0) if m.group(1)[1:-1].lower() in SAFE_QUERY_KEYS else f"{m.group(1)}***", masked)
        return masked


def _get_table_obj(metadata: sa.MetaData, table_name: str, schema: str | None = None) -> sa.Table | None:
    """Resolves a reflected SQLAlchemy Table by optional schema-qualified key or bare name."""
    if schema:
        tbl = metadata.tables.get(f"{schema}.{table_name}")
        if tbl is not None:
            return tbl
    return metadata.tables.get(table_name)


def reflect_schema(
    db_url: str,
    schema: str | None = None,
    statement_timeout_ms: int = 30000,
) -> tuple[sa.Engine, Any, sa.MetaData]:
    """Reflects schema using SQLAlchemy Core with strict read-only connection enforcement."""
    url_obj = sa.engine.url.make_url(db_url)
    backend = url_obj.get_backend_name()

    if backend == "sqlite":
        if url_obj.database in (None, "", ":memory:"):
            engine = sa.create_engine(db_url)
        else:
            db_path = Path(url_obj.database)
            if not db_path.exists():
                raise FileNotFoundError(f"SQLite database not found: {url_obj.database}")
            resolved_uri = f"file:{db_path.resolve()}?mode=ro"
            engine = sa.create_engine(
                "sqlite://",
                creator=lambda: sqlite3.connect(resolved_uri, uri=True),
            )

        @sa.event.listens_for(engine, "connect")
        def _set_sqlite_query_only(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA query_only = ON")
            finally:
                cursor.close()
    elif backend == "postgresql":
        engine = sa.create_engine(
            db_url,
            connect_args={
                "options": (
                    f"-c default_transaction_read_only=on "
                    f"-c lock_timeout=2000 "
                    f"-c statement_timeout={int(statement_timeout_ms)}"
                )
            },
        )
    else:
        engine = sa.create_engine(db_url)

    inspector = inspect(engine)
    metadata = sa.MetaData()
    metadata.reflect(bind=engine, schema=schema)
    return engine, inspector, metadata


def sample_rows(
    engine: sa.Engine,
    metadata: sa.MetaData,
    table_name: str,
    limit: int = 1000,
    schema: str | None = None,
) -> list[dict[str, Any]]:
    """Dialect-safe bounded row sampling using SQLAlchemy Core select(table).limit(n)."""
    table_obj = _get_table_obj(metadata, table_name, schema=schema)
    if table_obj is None:
        return []
    stmt = select(table_obj).limit(limit)
    with engine.connect() as conn:
        result = conn.execute(stmt)
        return [dict(r) for r in result.mappings().fetchall()]


def get_table_row_count(
    engine: sa.Engine,
    metadata: sa.MetaData,
    table_name: str,
    schema: str | None = None,
) -> int:
    """
    Calculates row count estimate using pg_class.reltuples on PostgreSQL (never
    falling back to full-table COUNT(*) on Postgres) or COUNT(*) on SQLite.
    """
    if engine.dialect.name == "postgresql":
        try:
            with engine.connect() as conn:
                if schema:
                    stmt = sa.text(
                        "SELECT c.reltuples::bigint, c.relkind "
                        "FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = :schema AND c.relname = :table"
                    )
                    row = conn.execute(stmt, {"schema": schema, "table": table_name}).fetchone()
                else:
                    stmt = sa.text(
                        "SELECT c.reltuples::bigint, c.relkind "
                        "FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = current_schema() AND c.relname = :table"
                    )
                    row = conn.execute(stmt, {"table": table_name}).fetchone()
                if row is not None:
                    est, relkind = row[0], row[1]
                    if relkind == "p":
                        part_stmt = sa.text(
                            "SELECT COALESCE(SUM(GREATEST(ch.reltuples, 0)), 0)::bigint "
                            "FROM pg_inherits i "
                            "JOIN pg_class p ON p.oid = i.inhparent "
                            "JOIN pg_namespace n ON n.oid = p.relnamespace "
                            "JOIN pg_class ch ON ch.oid = i.inhrelid "
                            "WHERE p.relname = :table AND n.nspname = COALESCE(:schema, current_schema())"
                        )
                        part_est = conn.execute(part_stmt, {"table": table_name, "schema": schema}).scalar()
                        return int(part_est or 0)
                    if est is not None and int(est) >= 0:
                        return int(est)
                return -1
        except sa.exc.SQLAlchemyError:
            return -1

    table_obj = _get_table_obj(metadata, table_name, schema=schema)
    if table_obj is None:
        return 0
    try:
        with engine.connect() as conn:
            cnt = conn.execute(select(func.count()).select_from(table_obj)).scalar()
            return int(cnt or 0)
    except sa.exc.SQLAlchemyError:
        return 0


def check_dangling_fks(
    engine: sa.Engine,
    metadata: sa.MetaData,
    child_table_name: str,
    ccol: str,
    parent_table_name: str,
    rcol: str,
    is_inferred: bool = False,
    schema: str | None = None,
    child_row_count: int | None = None,
    parent_row_count: int | None = None,
    max_scan_rows: int = 500_000,
    allow_text_cast_fallback: bool = False,
) -> dict[str, Any] | None:
    """
    Pushes dangling foreign key verification down to SQL via outer joins,
    gated by max_scan_rows to prevent full-table scan hazards on large prod tables.
    Returns explicit SKIPPED_LARGE_TABLE / SKIPPED_TIMEOUT states instead of false HEALTHY.
    """
    child_table = _get_table_obj(metadata, child_table_name, schema=schema)
    parent_table = _get_table_obj(metadata, parent_table_name, schema=schema)
    if child_table is None or parent_table is None:
        return None
    if ccol not in child_table.c or rcol not in parent_table.c:
        return None

    diag_sql = (
        f'SELECT c."{ccol}", COUNT(*) '
        f'FROM "{child_table_name}" c '
        f'LEFT JOIN "{parent_table_name}" p ON c."{ccol}" = p."{rcol}" '
        f'WHERE c."{ccol}" IS NOT NULL AND p."{rcol}" IS NULL '
        f'GROUP BY 1;'
    )

    if (
        (child_row_count is not None and (child_row_count > max_scan_rows or child_row_count < 0))
        or (parent_row_count is not None and (parent_row_count > max_scan_rows or parent_row_count < 0))
    ):
        return {
            "child_table": child_table_name,
            "child_col": ccol,
            "parent_table": parent_table_name,
            "parent_col": rcol,
            "is_inferred": is_inferred,
            "status": "SKIPPED_LARGE_TABLE",
            "orphan_row_count": None,
            "distinct_orphan_keys": None,
            "diagnostic_sql": diag_sql,
        }

    c_tbl = child_table.alias("c")
    p_tbl = parent_table.alias("p")
    c_col = c_tbl.c[ccol]
    p_col = p_tbl.c[rcol]

    def _run_orphan_counts(join_cond: Any) -> tuple[int, int]:
        stmt = (
            select(func.count(), func.count(func.distinct(c_col)))
            .select_from(c_tbl.outerjoin(p_tbl, join_cond))
            .where(c_col.is_not(None), p_col.is_(None))
        )
        with engine.connect() as conn:
            row = conn.execute(stmt).one()
            return int(row[0] or 0), int(row[1] or 0)

    used_text_cast = False
    try:
        orphan_row_count, distinct_orphan_keys = _run_orphan_counts(c_col == p_col)
    except sa.exc.SQLAlchemyError:
        if allow_text_cast_fallback:
            try:
                orphan_row_count, distinct_orphan_keys = _run_orphan_counts(
                    sa.cast(c_col, sa.Text) == sa.cast(p_col, sa.Text)
                )
                used_text_cast = True
            except sa.exc.SQLAlchemyError:
                return {
                    "child_table": child_table_name,
                    "child_col": ccol,
                    "parent_table": parent_table_name,
                    "parent_col": rcol,
                    "is_inferred": is_inferred,
                    "status": "SKIPPED_TIMEOUT",
                    "orphan_row_count": None,
                    "distinct_orphan_keys": None,
                    "diagnostic_sql": diag_sql,
                }
        else:
            return {
                "child_table": child_table_name,
                "child_col": ccol,
                "parent_table": parent_table_name,
                "parent_col": rcol,
                "is_inferred": is_inferred,
                "status": "SKIPPED_TIMEOUT",
                "orphan_row_count": None,
                "distinct_orphan_keys": None,
                "diagnostic_sql": diag_sql,
            }

    if orphan_row_count == 0:
        return None

    join_sql = (
        f'CAST(c."{ccol}" AS TEXT) = CAST(p."{rcol}" AS TEXT)'
        if used_text_cast
        else f'c."{ccol}" = p."{rcol}"'
    )
    diag_sql = (
        f'SELECT c."{ccol}", COUNT(*) '
        f'FROM "{child_table_name}" c '
        f'LEFT JOIN "{parent_table_name}" p ON {join_sql} '
        f'WHERE c."{ccol}" IS NOT NULL AND p."{rcol}" IS NULL '
        f'GROUP BY 1;'
    )

    return {
        "child_table": child_table_name,
        "child_col": ccol,
        "parent_table": parent_table_name,
        "parent_col": rcol,
        "is_inferred": is_inferred,
        "status": "ORPHANED_RECORDS_DETECTED",
        "orphan_row_count": orphan_row_count,
        "distinct_orphan_keys": distinct_orphan_keys,
        "diagnostic_sql": diag_sql,
    }


def extract_stem(col_name: str, suffixes: list[str], min_stem_len: int = 3) -> str:
    """Extracts column name stem by stripping known identifier suffixes."""
    c_lower = col_name.lower()
    for s in suffixes:
        if c_lower.endswith(s) and len(c_lower) - len(s) >= min_stem_len:
            return c_lower[:-len(s)]
    return c_lower


def _has_shared_code_pattern(child_vals: set[Any], parent_vals: set[Any]) -> bool:
    """Returns True when both value sets are predominantly non-numeric strings sharing a code prefix (e.g. STF-)."""
    c_strs = [v for v in child_vals if isinstance(v, str) and v.strip()]
    p_strs = [v for v in parent_vals if isinstance(v, str) and v.strip()]
    if not c_strs or not p_strs:
        return False
    if len(c_strs) / len(child_vals) < 0.8 or len(p_strs) / len(parent_vals) < 0.8:
        return False
    c_prefixes = {m.group(1).upper() for s in c_strs if (m := _CODE_PREFIX_RE.match(s.strip()))}
    p_prefixes = {m.group(1).upper() for s in p_strs if (m := _CODE_PREFIX_RE.match(s.strip()))}
    return bool(c_prefixes and p_prefixes and (c_prefixes & p_prefixes))


def infer_foreign_keys(
    engine: sa.Engine,
    metadata: sa.MetaData,
    table_names: list[str],
    declared_fks: dict[str, list[dict[str, Any]]],
    samples_by_table: dict[str, list[dict[str, Any]]],
    rules: dict,
    inspector: Any = None,
    schema: str | None = None,
    row_counts_by_table: dict[str, int] | None = None,
    max_scan_rows: int = 500_000,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """
    Empirical Shadow Foreign Key inference engine:
    Discovers unconstrained relational dependencies against declared single-column PKs
    and UNIQUE-backed columns using stem/synonym/code-pattern heuristics and sample overlaps.
    Returns (inferred_fks_by_table, dangling_findings_by_table).
    """
    fk_cfg = rules.get("fk_inference", {})
    suffixes = fk_cfg.get("id_suffixes", ["_id", "_ref", "_code", "_no", "_num", "_key", "_fk"])
    min_stem_len = fk_cfg.get("min_stem_length", 3)
    min_overlap = fk_cfg.get("min_overlap_ratio", 0.80)

    if inspector is None:
        inspector = inspect(engine)

    # Build declared FK lookup {(child_table, child_col): True}
    covered_declared: set[tuple[str, str]] = set()
    for t, fk_list in declared_fks.items():
        for fk in fk_list:
            c_cols = fk.get("constrained_columns") or []
            if c_cols:
                covered_declared.add((t, c_cols[0]))

    # Gather candidate parent columns STRICTLY restricted to declared single-column PKs
    # or single-column UNIQUE constraints / UNIQUE indexes.
    parent_candidates: dict[tuple[str, str], tuple[set[Any], bool]] = {}
    for p_table in table_names:
        table_obj = _get_table_obj(metadata, p_table, schema=schema)
        if table_obj is None:
            continue
        p_samples = samples_by_table.get(p_table, [])
        pk_cols = [c.name for c in table_obj.primary_key.columns] if table_obj.primary_key is not None else []
        single_pk_col = pk_cols[0] if len(pk_cols) == 1 else None

        unique_cols: set[str] = set()
        try:
            for uc in inspector.get_unique_constraints(p_table, schema=schema) or []:
                u_cols = uc.get("column_names") or []
                if len(u_cols) == 1:
                    unique_cols.add(u_cols[0])
        except (sa.exc.SQLAlchemyError, NotImplementedError):
            pass
        try:
            for idx in inspector.get_indexes(p_table, schema=schema) or []:
                if idx.get("unique"):
                    i_cols = idx.get("column_names") or []
                    if len(i_cols) == 1:
                        unique_cols.add(i_cols[0])
        except (sa.exc.SQLAlchemyError, NotImplementedError):
            pass

        for c in table_obj.columns:
            cname = c.name
            is_single_pk = cname == single_pk_col
            is_unique = cname in unique_cols or bool(getattr(c, "unique", False))
            if not (is_single_pk or is_unique):
                continue
            try:
                non_null_vals = {r[cname] for r in p_samples if r.get(cname) is not None}
            except TypeError:
                non_null_vals = {str(r[cname]) for r in p_samples if r.get(cname) is not None}
            if non_null_vals:
                parent_candidates[(p_table, cname)] = (non_null_vals, is_single_pk)

    inferred_by_table: dict[str, list[dict[str, Any]]] = {t: [] for t in table_names}
    dangling_by_table: dict[str, list[dict[str, Any]]] = {t: [] for t in table_names}

    # Semantic stem aliases for public sector / municipal schemas
    stem_synonyms = {
        "officer": ["staff", "officers", "employees", "users"],
        "housing_officer": ["staff", "officers"],
        "citizen": ["citizens", "residents", "people", "clients"],
        "claimant": ["citizens", "residents", "clients"],
        "property": ["properties", "property_master", "units", "dwellings"],
        "tenant": ["tenants", "citizens"],
    }

    for c_table in table_names:
        c_samples = samples_by_table.get(c_table, [])
        table_obj = _get_table_obj(metadata, c_table, schema=schema)
        if table_obj is None:
            continue

        c_pk_cols = [c.name for c in table_obj.primary_key.columns] if table_obj.primary_key is not None else []
        for col in table_obj.columns:
            c_col = col.name
            if c_col in c_pk_cols:
                continue
            if (c_table, c_col) in covered_declared:
                continue

            has_suffix = any(c_col.lower().endswith(sfx) for sfx in suffixes)
            if not has_suffix:
                continue

            c_stem = extract_stem(c_col, suffixes, min_stem_len)
            try:
                child_vals = {r[c_col] for r in c_samples if r.get(c_col) is not None}
            except TypeError:
                child_vals = {str(r[c_col]) for r in c_samples if r.get(c_col) is not None}
            if not child_vals:
                continue

            best_match: dict[str, Any] | None = None
            best_rank: tuple[int, int, float, str, str] | None = None

            for (p_table, p_col), (p_vals, p_is_pk) in parent_candidates.items():
                if p_table == c_table:
                    continue  # skip self-reference in inference heuristic for safety

                p_stem = extract_stem(p_col, suffixes, min_stem_len)
                p_table_clean = p_table.lower()

                # Check naming alignment heuristics (tiered, no bare suffix_match)
                match_tier = 0
                match_reason_str = ""

                # 1. Direct column name match (e.g. citizen_id == citizen_id)
                if c_col.lower() == p_col.lower():
                    match_tier = 4
                    match_reason_str = "exact_column_name_match"
                # 2. Stem matches parent table name (singular/plural)
                elif (
                    c_stem == p_table_clean
                    or c_stem + "s" == p_table_clean
                    or c_stem.rstrip("s") == p_table_clean
                ):
                    match_tier = 3
                    match_reason_str = "table_stem_match"
                # 3. Domain synonyms match (e.g. officer -> staff)
                elif c_stem in stem_synonyms and p_table_clean in stem_synonyms[c_stem]:
                    match_tier = 3
                    match_reason_str = f"domain_synonym_match ({c_stem} -> {p_table})"
                # 4. Stems match
                elif c_stem == p_stem:
                    match_tier = 2
                    match_reason_str = "column_stem_match"
                # 5. High-signal non-numeric code-pattern overlap (e.g. STF- prefix)
                elif _has_shared_code_pattern(child_vals, p_vals):
                    match_tier = 1
                    match_reason_str = "code_pattern_match"

                if match_tier == 0:
                    continue

                overlap_count = len(child_vals & p_vals)
                overlap_ratio = overlap_count / len(child_vals)

                if overlap_ratio >= float(min_overlap):
                    conf = min(
                        0.99,
                        max(0.70, overlap_ratio * 0.95 + (0.05 if match_tier >= 2 else 0.0)),
                    )
                    # Deterministic tie-breaking:
                    # 1. declared PK > unique index
                    # 2. higher match tier
                    # 3. higher overlap ratio
                    # 4. lexicographically smaller parent table / column
                    is_better = False
                    if best_rank is None:
                        is_better = True
                    else:
                        cand_primary = (1 if p_is_pk else 0, match_tier, overlap_ratio)
                        best_primary = best_rank[:3]
                        if cand_primary > best_primary or (
                            cand_primary == best_primary and (p_table, p_col) < (best_rank[3], best_rank[4])
                        ):
                            is_better = True

                    if is_better:
                        best_rank = (1 if p_is_pk else 0, match_tier, overlap_ratio, p_table, p_col)
                        best_match = {
                            "child_table": c_table,
                            "child_col": c_col,
                            "parent_table": p_table,
                            "parent_col": p_col,
                            "confidence": round(conf, 2),
                            "match_reason": f"{match_reason_str} + {overlap_ratio * 100:.1f}% sample value overlap",
                        }

            if best_match:
                inferred_by_table[c_table].append(best_match)
                # Check for dangling orphaned records on the inferred FK
                dangling = check_dangling_fks(
                    engine,
                    metadata,
                    c_table,
                    best_match["child_col"],
                    best_match["parent_table"],
                    best_match["parent_col"],
                    is_inferred=True,
                    schema=schema,
                    child_row_count=(row_counts_by_table or {}).get(c_table),
                    parent_row_count=(row_counts_by_table or {}).get(best_match["parent_table"]),
                    max_scan_rows=max_scan_rows,
                )
                if dangling:
                    dangling_by_table[c_table].append(dangling)

    return inferred_by_table, dangling_by_table


def audit_dms_table_blockers(
    table_name: str,
    declared_pk: list[str],
    col_profiles: dict[str, dict[str, Any]],
    dialect: str = "sqlite",
    rules: dict | None = None,
) -> list[dict[str, Any]]:
    """Evaluates AWS DMS CDC replication blockers at the table and column levels."""
    if rules is not None and not fc.is_pack_enabled("aws_dms_cdc", rules):
        return []

    blockers: list[dict[str, Any]] = []
    has_pk = bool(declared_pk and len(declared_pk) > 0)

    # Blocker 1: Missing PK for CDC replication
    if not has_pk:
        blockers.append({
            "blocker_id": "missing_primary_key_for_cdc",
            "severity": "CRITICAL",
            "column": None,
            "description": "Table has no declared Primary Key or Unique Index. AWS DMS Full Load + CDC cannot replicate incremental UPDATE or DELETE events without a Primary Key.",
        })
    elif len(declared_pk) > 1:
        # True Composite Primary Key
        for pk_col in declared_pk:
            c_prof = col_profiles.get(pk_col, {})
            is_nullable = c_prof.get("null_rate", 0.0) > 0.0 or (dialect != "sqlite" and c_prof.get("nullable") is True)
            if is_nullable:
                blockers.append({
                    "blocker_id": "composite_pk_with_nullable_member",
                    "severity": "HIGH",
                    "column": pk_col,
                    "description": f"Composite primary key member '{pk_col}' is nullable or contains NULLs, violating replication engine constraints.",
                })
    else:
        # Single-Column Primary Key: only emit if actual NULL values exist in the sample
        pk_col = declared_pk[0]
        c_prof = col_profiles.get(pk_col, {})
        if c_prof.get("null_rate", 0.0) > 0.0:
            blockers.append({
                "blocker_id": "nullable_primary_key_with_nulls",
                "severity": "CRITICAL",
                "column": pk_col,
                "description": f"Primary key column '{pk_col}' contains NULL values in sample, violating entity integrity.",
            })

    # Blocker 3: LOB column without Primary Key
    lob_types = {"TEXT", "CLOB", "BLOB", "IMAGE", "NVARCHAR(MAX)", "BYTEA"}
    for col_name, c_prof in col_profiles.items():
        dt = c_prof.get("declared_type", "").upper()
        if any(lt in dt for lt in lob_types) and not has_pk:
            blockers.append({
                "blocker_id": "lob_column_without_pk",
                "severity": "CRITICAL",
                "column": col_name,
                "description": f"Table contains LOB column '{col_name}' without a Primary Key. AWS DMS CDC replication fails on keyless LOB tables.",
            })

        # Promote critical column flaws into DMS blockers (sanitized rule/count-level description only)
        for f in c_prof.get("flaws", []):
            if f["flaw_id"] in {"postgres_null_byte_poison", "cp1252_encoding_ghosts", "legacy_proprietary_datatype"}:
                rate_pct = float(f.get("affected_rate", 0.0)) * 100.0
                sanitized_desc = (
                    f"[{f['flaw_id']}] Column '{col_name}' triggered DMS replication blocker "
                    f"({rate_pct:.1f}% affected sample rate)."
                )
                blockers.append({
                    "blocker_id": f["flaw_id"],
                    "severity": f["severity"],
                    "column": col_name,
                    "description": sanitized_desc,
                })

    return blockers


def profile_column(
    table_name: str,
    col_name: str,
    declared_type: str,
    nullable: bool,
    is_pk: bool,
    sample_rows_list: list[dict[str, Any]],
    rules: dict,
    is_composite_pk: bool = False,
    is_fk: bool = False,
    dialect: str = "sqlite",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Profiles a single column for statistical rates and corruption flaws."""
    values = [r.get(col_name) for r in sample_rows_list]
    total_samples = len(sample_rows_list)

    null_count = sum(1 for v in values if v is None)
    null_rate = round(null_count / max(total_samples, 1), 4)

    non_null_values = [v for v in values if v is not None]
    try:
        distinct_count = len(set(non_null_values))
    except TypeError:
        distinct_count = len({str(v) for v in non_null_values})
    distinct_rate = round(distinct_count / max(len(non_null_values), 1), 4)

    flaws = fc.detect_column_flaws(
        values=values,
        col_name=col_name,
        declared_type=declared_type,
        is_pk=is_pk,
        rules_dict=rules,
        table_name=table_name,
        is_composite_pk=is_composite_pk,
        is_fk=is_fk,
        dialect=dialect,
    )
    recommended_target_type = declared_type

    # Pick recommended target type from highest severity flaw or sensible standard
    if flaws:
        sev_priority = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "WARN": 1, "LOW": 1}
        sorted_flaws = sorted(flaws, key=lambda f: sev_priority.get(str(f["severity"]).upper(), 0), reverse=True)
        top_art = fc.build_remediation_artifacts(
            sorted_flaws[0]["flaw_id"], table_name, col_name, declared_type, rules_dict=rules
        )
        recommended_target_type = top_art["recommended_target_type"]
    else:
        dt_up = declared_type.upper()
        if "TIMESTAMPTZ" in dt_up or "WITH TIME ZONE" in dt_up:
            recommended_target_type = "TIMESTAMPTZ"
        elif "INT" in dt_up:
            recommended_target_type = "BIGINT" if is_pk else "INTEGER"
        elif "VARCHAR" in dt_up or "CHARACTER VARYING" in dt_up:
            recommended_target_type = declared_type if "(" in declared_type else "VARCHAR(255)"
        elif "CHAR" in dt_up:
            recommended_target_type = declared_type if "(" in declared_type else "VARCHAR(255)"
        elif "FLOAT" in dt_up or "DOUBLE" in dt_up or "REAL" in dt_up:
            recommended_target_type = "NUMERIC(18,4)"
        elif "DATE" in dt_up or "TIME" in dt_up:
            recommended_target_type = "TIMESTAMP"
        else:
            recommended_target_type = declared_type

    col_meta = {
        "declared_type": declared_type,
        "recommended_target_type": recommended_target_type,
        "nullable": nullable,
        "is_declared_pk": is_pk,
        "null_rate": null_rate,
        "distinct_rate": distinct_rate,
        "flaws": flaws,
    }

    return col_meta, flaws


def build_dependency_graph(
    table_names: list[str],
    declared_fks: dict[str, list[dict[str, Any]]],
    inferred_fks: dict[str, list[dict[str, Any]]],
) -> tuple[nx.DiGraph, list[str], list[list[str]], str]:
    """
    Builds topological graph with edges: child -> parent (child depends on parent existing).
    Computes safe load order, flags circular dependencies, and renders Mermaid diagram.
    """
    g = nx.DiGraph()
    g.add_nodes_from(table_names)

    mermaid_edges: list[str] = []

    for c_table, fk_list in declared_fks.items():
        for fk in fk_list:
            ref_table = fk.get("referred_table")
            if ref_table and ref_table in table_names:
                g.add_edge(c_table, ref_table)
                mermaid_edges.append(f"  {c_table} --> {ref_table};")

    for c_table, inf_list in inferred_fks.items():
        for inf in inf_list:
            ref_table = inf.get("parent_table")
            if ref_table and ref_table in table_names and not g.has_edge(c_table, ref_table):
                g.add_edge(c_table, ref_table)
                mermaid_edges.append(f"  {c_table} -.->|inferred| {ref_table};")

    mermaid_dag = "graph TD;\n" + ("\n".join(mermaid_edges) if mermaid_edges else "\n".join(f"  {t};" for t in table_names))

    cycles: list[list[str]] = []
    try:
        # Parents first: reverse topological order
        load_order = list(reversed(list(nx.topological_sort(g))))
    except nx.NetworkXUnfeasible:
        cycles = list(nx.simple_cycles(g))
        condensed = nx.condensation(g)
        cond_order = list(reversed(list(nx.topological_sort(condensed))))
        load_order = []
        for n in cond_order:
            load_order.extend(condensed.nodes[n]["members"])

    return g, load_order, cycles, mermaid_dag


def _effort_band(hours: float, p0_count: int) -> str:
    """Maps remediation scope to a qualitative engineering effort band."""
    if hours <= 0 and p0_count == 0:
        return "None (cutover ready)"
    if hours <= 8 and p0_count <= 1:
        return "Low (< 1 day)"
    if hours <= 24:
        return "Medium (1-3 days)"
    if hours <= 80:
        return "High (1-2 weeks)"
    return "Very High (2+ weeks)"


def calculate_readiness_scores(
    tables_profile: dict[str, dict[str, Any]],
    has_fk_cycles: bool,
    rules: dict,
    sequence_lag_findings: list[dict[str, Any]] | None = None,
) -> tuple[int, str, float, dict[str, int]]:
    """
    Computes deterministic readiness score (0-100), readiness grade,
    remediation hours, and pillar + P0/P1/P2 blocker counts without double-counting promoted DMS flaws.
    """
    weights = rules.get("remediation_hours_weights", {"CRITICAL": 4.0, "HIGH": 2.0, "MEDIUM": 1.0, "WARN": 0.5})
    crit_w = float(weights.get("CRITICAL", 4.0))
    high_w = float(weights.get("HIGH", 2.0))
    med_w = float(weights.get("MEDIUM", 1.0))
    warn_w = float(weights.get("WARN", 0.5))

    blocker_counts = {
        "dms_replication_blockers": 0,
        "referential_integrity_failures": 0,
        "semantic_data_rot": 0,
        "shadow_pii_exposures": 0,
        "custom_rules": 0,
        "p0_blockers": 0,
        "p1_high": 0,
        "p2_cleanup": 0,
    }

    total_table_score = 0
    total_remediation_hours = 0.0
    worst_table_score = 100

    for tdata in tables_profile.values():
        # Start table at 100 points
        tscore = 100

        # DMS blockers
        dms_blockers = tdata.get("dms_blockers", [])
        promoted_dms_flaws: set[tuple[str | None, str | None]] = set()
        blocker_counts["dms_replication_blockers"] += len(dms_blockers)
        for b in dms_blockers:
            if b.get("column") is not None:
                promoted_dms_flaws.add((b.get("column"), b.get("blocker_id")))
            sev = str(b.get("severity", "CRITICAL")).upper()
            if sev == "CRITICAL":
                blocker_counts["p0_blockers"] += 1
            elif sev == "HIGH":
                blocker_counts["p1_high"] += 1
            else:
                blocker_counts["p2_cleanup"] += 1
            if sev == "CRITICAL":
                tscore -= 25
                total_remediation_hours += crit_w
            elif sev == "HIGH":
                tscore -= 12
                total_remediation_hours += high_w
            elif sev == "MEDIUM":
                tscore -= 8
                total_remediation_hours += med_w
            else:
                tscore -= 4
                total_remediation_hours += warn_w

        # Dangling FK findings (skip non-orphan SKIPPED_LARGE_TABLE / SKIPPED_TIMEOUT states)
        dangling = tdata.get("dangling_fk_findings", [])
        real_dangling = [
            d for d in dangling
            if str(d.get("status", "ORPHANED_RECORDS_DETECTED")) == "ORPHANED_RECORDS_DETECTED"
        ]
        blocker_counts["referential_integrity_failures"] += len(real_dangling)
        for _ in real_dangling:
            blocker_counts["p1_high"] += 1
            tscore -= 20
            total_remediation_hours += high_w  # 2.0h per dangling FK fix

        # Column flaws (skip DMS column flaws already scored/accounted in dms_blockers)
        for col_name, c_prof in tdata.get("columns", {}).items():
            for f in c_prof.get("flaws", []):
                cat = f.get("category", "")
                flaw_id = f.get("flaw_id")
                if (col_name, flaw_id) in promoted_dms_flaws or cat == "dms_replication_blockers":
                    continue

                sev = str(f.get("severity", "WARN")).upper()
                if sev == "CRITICAL":
                    blocker_counts["p0_blockers"] += 1
                elif sev == "HIGH":
                    blocker_counts["p1_high"] += 1
                else:
                    blocker_counts["p2_cleanup"] += 1

                if cat == "shadow_pii_exposures":
                    blocker_counts["shadow_pii_exposures"] += 1
                elif cat == "semantic_data_rot":
                    blocker_counts["semantic_data_rot"] += 1
                elif cat == "referential_and_key_integrity":
                    blocker_counts["referential_integrity_failures"] += 1
                else:
                    blocker_counts["custom_rules"] += 1

                custom_hours = f.get("remediation_hours")
                if sev == "CRITICAL":
                    tscore -= 25
                    total_remediation_hours += float(custom_hours) if custom_hours is not None else crit_w
                elif sev == "HIGH":
                    tscore -= 12
                    total_remediation_hours += float(custom_hours) if custom_hours is not None else high_w
                elif sev == "MEDIUM":
                    tscore -= 8
                    total_remediation_hours += float(custom_hours) if custom_hours is not None else med_w
                else:
                    tscore -= 4
                    total_remediation_hours += float(custom_hours) if custom_hours is not None else warn_w

        tdata["table_readiness_score"] = max(0, tscore)
        worst_table_score = min(worst_table_score, tdata["table_readiness_score"])
        total_table_score += tdata["table_readiness_score"]

    # Sequence lag findings (FB-001) are P0 cutover blockers
    seq_lags = sequence_lag_findings or []
    blocker_counts["p0_blockers"] += len(seq_lags)
    total_remediation_hours += len(seq_lags) * 0.5

    num_tables = max(len(tables_profile), 1)
    avg_score = round(total_table_score / num_tables)
    if has_fk_cycles:
        avg_score = max(0, avg_score - 15)
    if seq_lags:
        avg_score = max(0, avg_score - min(30, len(seq_lags) * 10))

    # Worst-table / P0 cap: clean lookup tables must not dilute P0 cutover blockers into Low Risk
    if blocker_counts["p0_blockers"] > 0 or worst_table_score < 40:
        avg_score = min(avg_score, 79)

    overall_score = max(0, min(100, avg_score))

    # Determine grade
    if overall_score >= 85 and blocker_counts["p0_blockers"] == 0:
        grade = "Low Risk"
    elif overall_score >= 60:
        grade = "Moderate Risk"
    else:
        grade = "High Risk"

    return overall_score, grade, round(total_remediation_hours, 1), blocker_counts


def get_server_version_info(engine: sa.Engine) -> dict[str, Any]:
    """Read-only server version detection and Cloud Postgres Extended Support cost alert."""
    if engine.dialect.name != "postgresql":
        return {
            "server_version": None,
            "server_major_version": None,
            "extended_support_alert": None,
        }

    server_version: str | None = None
    major: int | None = None
    try:
        with engine.connect() as conn:
            ver_row = conn.execute(sa.text("SHOW server_version")).scalar()
            num_row = conn.execute(sa.text("SHOW server_version_num")).scalar()
            if ver_row:
                server_version = str(ver_row).strip()
            if num_row:
                major = int(str(num_row).strip()) // 10000
    except (sa.exc.SQLAlchemyError, ValueError, TypeError):
        return {
            "server_version": None,
            "server_major_version": None,
            "extended_support_alert": None,
        }

    alert: dict[str, Any] | None = None
    if major is not None and major <= 14:
        if major == 14:
            alert = {
                "major_version": 14,
                "severity": "HIGH",
                "headline": "PostgreSQL 14 Extended Support billing cliffs: Feb 1, 2027 (Azure) / Mar 1, 2027 (AWS RDS)",
                "details": (
                    "Azure Flexible Server PG 14 Extended Support starts Feb 1, 2027 ($0.070/vCore-hr East US). "
                    "AWS RDS PG 14 standard support ends Feb 28, 2027; Extended Support starts Mar 1, 2027 "
                    "($0.100/vCPU-hr US East, $0.112/vCPU-hr Ireland, billed on Multi-AZ standbys: "
                    "~$14k/yr per 16 billed vCPUs in Yr 1-2)."
                ),
            }
        else:
            alert = {
                "major_version": major,
                "severity": "CRITICAL",
                "headline": f"PostgreSQL {major} is already in Cloud Extended Support billing",
                "details": (
                    f"AWS RDS and Azure Extended Support surcharges are already active for PG {major} "
                    "($0.100-$0.200/vCPU-hr on AWS RDS, billed on Multi-AZ standbys; PG 12 jumps to "
                    "Year 3 pricing $0.200/vCPU-hr on Mar 1, 2027)."
                ),
            }

    return {
        "server_version": server_version,
        "server_major_version": major,
        "extended_support_alert": alert,
    }


def check_sequence_lag(
    engine: sa.Engine,
    table_names: list[str],
    columns_meta_by_table: dict[str, list[dict[str, Any]]],
    schema: str | None = None,
) -> list[dict[str, Any]]:
    """
    FB-001: Read-only sequence-lag check on PostgreSQL.
    Uses a single pg_depend/pg_class/pg_attribute catalog query (avoiding N+1 round-trips)
    and isolates per-table MAX(col) queries so one timeout never discards other findings.
    """
    if engine.dialect.name != "postgresql":
        return []

    findings: list[dict[str, Any]] = []
    table_set = set(table_names)
    try:
        with engine.connect() as conn:
            active_schema = schema or conn.execute(sa.text("SELECT current_schema()")).scalar() or "public"
            owned_rows = conn.execute(
                sa.text(
                    "SELECT tbl.relname AS table_name, "
                    "       att.attname AS col_name, "
                    "       seq_ns.nspname AS seq_schema, "
                    "       seq.relname AS seq_name, "
                    "       ps.last_value "
                    "FROM pg_depend d "
                    "JOIN pg_class seq ON seq.oid = d.objid AND seq.relkind = 'S' "
                    "JOIN pg_namespace seq_ns ON seq_ns.oid = seq.relnamespace "
                    "JOIN pg_class tbl ON tbl.oid = d.refobjid "
                    "JOIN pg_namespace tbl_ns ON tbl_ns.oid = tbl.relnamespace "
                    "JOIN pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = d.refobjsubid "
                    "JOIN pg_sequences ps ON ps.schemaname = seq_ns.nspname AND ps.sequencename = seq.relname "
                    "WHERE d.deptype IN ('a', 'i') "
                    "  AND tbl_ns.nspname = :schema"
                ),
                {"schema": active_schema},
            ).fetchall()
    except (sa.exc.SQLAlchemyError, ValueError, TypeError):
        return []

    for row in owned_rows:
        t, cname, seq_schema, seq_name, last_val = row[0], row[1], row[2], row[3], row[4]
        if t not in table_set:
            continue
        esc_schema = active_schema.replace('"', '""')
        esc_tbl = t.replace('"', '""')
        esc_col = cname.replace('"', '""')
        esc_seq_schema = seq_schema.replace('"', '""')
        esc_seq_name = seq_name.replace('"', '""')
        norm_seq = f"{seq_schema}.{seq_name}"
        try:
            with engine.connect() as conn:
                max_val = conn.exec_driver_sql(
                    f'SELECT COALESCE(MAX("{esc_col}"), 0) FROM "{esc_schema}"."{esc_tbl}"'
                ).scalar()
        except (sa.exc.SQLAlchemyError, ValueError, TypeError):
            continue

        if max_val is None:
            max_val = 0
        eff_last = 0 if last_val is None else int(last_val)
        if eff_last < int(max_val):
            reset_seq_ref = f'"{esc_seq_schema}"."{esc_seq_name}"'
            reset_sql = (
                f"SELECT setval('{reset_seq_ref}', "
                f'COALESCE((SELECT MAX("{esc_col}") FROM "{esc_schema}"."{esc_tbl}"), 1), true);'
            )
            findings.append({
                "table": t,
                "column": cname,
                "sequence": norm_seq,
                "last_value": last_val,
                "max_column_value": int(max_val),
                "lag": int(max_val) - eff_last,
                "reset_sql": reset_sql,
                "severity": "HIGH",
                "evidence": (
                    f"Sequence {norm_seq} last_value ({eff_last}) < MAX({t}.{cname}) ({int(max_val)}): "
                    "next INSERT after COPY/DMS load will fail with duplicate key error."
                ),
            })

    return findings


def check_pg_upgrade_catalog(
    engine: sa.Engine,
    schema: str | None = None,
) -> dict[str, Any]:
    """
    Zero-scan PostgreSQL pg_catalog upgrade readiness checks (PG 14 -> 16/17/18).
    Each query is isolated in its own try/except so restricted roles or older PG
    versions degrade gracefully without aborting the audit.
    """
    result: dict[str, Any] = {
        "applicable": False,
        "collation_drift": None,
        "extensions": [],
        "logical_replication": {
            "wal_level": None,
            "tables_missing_pk_default_replica_identity": [],
        },
        "unlogged_tables": [],
        "int4_sequence_saturation": [],
    }
    if engine.dialect.name != "postgresql":
        return result

    result["applicable"] = True

    # 1. datcollversion / glibc collation drift (PG 15+ has datcollversion; PG 14 may raise UndefinedColumn)
    try:
        with engine.connect() as conn:
            row = conn.execute(
                sa.text(
                    "SELECT datname, datcollate, datcollversion, "
                    "       pg_database_collation_actual_version(oid) AS actual_version "
                    "FROM pg_database WHERE datname = current_database()"
                )
            ).fetchone()
            if row is not None:
                recorded = row[2]
                actual = row[3]
                drifted = bool(recorded and actual and str(recorded) != str(actual))
                result["collation_drift"] = {
                    "datcollate": str(row[1]) if row[1] else None,
                    "recorded_version": str(recorded) if recorded else None,
                    "actual_version": str(actual) if actual else None,
                    "drift_detected": drifted,
                    "status": "DRIFT_DETECTED" if drifted else "OK",
                }
    except sa.exc.SQLAlchemyError:
        # PG 14 does not expose datcollversion; record datcollate only
        try:
            with engine.connect() as conn:
                row = conn.execute(
                    sa.text("SELECT datcollate FROM pg_database WHERE datname = current_database()")
                ).fetchone()
                result["collation_drift"] = {
                    "datcollate": str(row[0]) if row and row[0] else None,
                    "recorded_version": None,
                    "actual_version": None,
                    "drift_detected": False,
                    "status": "UNAVAILABLE_ON_PG14",
                }
        except sa.exc.SQLAlchemyError:
            pass

    # 2. Installed pg_extension inventory
    try:
        with engine.connect() as conn:
            ext_rows = conn.execute(
                sa.text(
                    "SELECT extname, extversion FROM pg_extension "
                    "WHERE extname != 'plpgsql' ORDER BY extname"
                )
            ).fetchall()
            result["extensions"] = [
                {"name": str(r[0]), "version": str(r[1])} for r in ext_rows
            ]
    except sa.exc.SQLAlchemyError:
        pass

    # 3. Logical replication readiness: SHOW wal_level + relreplident='d' on tables missing PKs
    try:
        with engine.connect() as conn:
            wal_level = conn.execute(sa.text("SHOW wal_level")).scalar()
            result["logical_replication"]["wal_level"] = str(wal_level) if wal_level else None
    except sa.exc.SQLAlchemyError:
        pass

    try:
        with engine.connect() as conn:
            repl_rows = conn.execute(
                sa.text(
                    "SELECT c.relname, c.relreplident "
                    "FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relkind = 'r' "
                    "  AND n.nspname = COALESCE(:schema, current_schema()) "
                    "  AND c.relreplident = 'd' "
                    "  AND NOT EXISTS ("
                    "      SELECT 1 FROM pg_constraint con "
                    "      WHERE con.conrelid = c.oid AND con.contype = 'p'"
                    "  ) "
                    "ORDER BY c.relname"
                ),
                {"schema": schema},
            ).fetchall()
            result["logical_replication"]["tables_missing_pk_default_replica_identity"] = [
                str(r[0]) for r in repl_rows
            ]
    except sa.exc.SQLAlchemyError:
        pass

    # 4. UNLOGGED tables (pg_class WHERE relpersistence = 'u')
    try:
        with engine.connect() as conn:
            unlogged_rows = conn.execute(
                sa.text(
                    "SELECT c.relname "
                    "FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE c.relkind IN ('r', 'p') "
                    "  AND c.relpersistence = 'u' "
                    "  AND n.nspname = COALESCE(:schema, current_schema()) "
                    "ORDER BY c.relname"
                ),
                {"schema": schema},
            ).fetchall()
            result["unlogged_tables"] = [str(r[0]) for r in unlogged_rows]
    except sa.exc.SQLAlchemyError:
        pass

    # 5. INT4 sequence saturation (pg_sequences where data_type = 'integer' and last_value > 70% of 2147483647)
    int4_max = 2_147_483_647
    int4_threshold = int(int4_max * 0.70)
    try:
        with engine.connect() as conn:
            sat_rows = conn.execute(
                sa.text(
                    "SELECT schemaname, sequencename, last_value "
                    "FROM pg_sequences "
                    "WHERE data_type = 'integer' "
                    "  AND schemaname = COALESCE(:schema, current_schema()) "
                    "  AND last_value IS NOT NULL "
                    "  AND last_value > :threshold "
                    "ORDER BY last_value DESC"
                ),
                {"schema": schema, "threshold": int4_threshold},
            ).fetchall()
            for r in sat_rows:
                last_val = int(r[2])
                pct = round((last_val / int4_max) * 100.0, 2)
                result["int4_sequence_saturation"].append({
                    "sequence": f"{r[0]}.{r[1]}",
                    "last_value": last_val,
                    "max_value": int4_max,
                    "pct_used": pct,
                    "severity": "CRITICAL" if pct >= 90.0 else "HIGH",
                })
    except sa.exc.SQLAlchemyError:
        pass

    return result


def run_profile(
    db_url: str,
    out_path: str = "profile.json",
    rules_path: str | None = None,
    schema: str | None = None,
    statement_timeout_ms: int = 30000,
    label: str | None = None,
    max_scan_rows: int = 500_000,
) -> dict:
    """
    Executes the full read-only profiling scan against db_url and outputs profile.json.
    """
    rules = fc.load_rules(rules_path)
    sample_size = rules.get("profiling_sample_size", 1000)

    engine, inspector, metadata = reflect_schema(
        db_url,
        schema=schema,
        statement_timeout_ms=statement_timeout_ms,
    )
    try:
        dialect_name = engine.dialect.name
        redacted_url = label or mask_db_url(db_url, redact_target=True)
        version_info = get_server_version_info(engine)

        table_names = inspector.get_table_names(schema=schema)
        if dialect_name == "postgresql" and table_names:
            try:
                with engine.connect() as conn:
                    part_rows = conn.execute(
                        sa.text(
                            "SELECT c.relname FROM pg_class c "
                            "JOIN pg_namespace n ON n.oid = c.relnamespace "
                            "WHERE c.relispartition = true "
                            "  AND n.nspname = COALESCE(:schema, current_schema())"
                        ),
                        {"schema": schema},
                    ).fetchall()
                    child_parts = {r[0] for r in part_rows}
                    if child_parts:
                        table_names = [t for t in table_names if t not in child_parts]
            except sa.exc.SQLAlchemyError:
                pass

        # Pre-collect declared PKs and FKs
        pk_by_table: dict[str, list[str]] = {}
        declared_fks_by_table: dict[str, list[dict[str, Any]]] = {}
        columns_meta_by_table: dict[str, list[dict[str, Any]]] = {}
        samples_by_table: dict[str, list[dict[str, Any]]] = {}
        row_counts_by_table: dict[str, int] = {}

        for t in table_names:
            pk_constraint = inspector.get_pk_constraint(t, schema=schema) or {}
            pk_by_table[t] = pk_constraint.get("constrained_columns") or []
            declared_fks_by_table[t] = inspector.get_foreign_keys(t, schema=schema) or []
            columns_meta_by_table[t] = inspector.get_columns(t, schema=schema) or []
            samples_by_table[t] = sample_rows(engine, metadata, t, limit=sample_size, schema=schema)
            row_counts_by_table[t] = get_table_row_count(engine, metadata, t, schema=schema)

        # Infer Shadow FKs
        inferred_fks_by_table, inferred_dangling = infer_foreign_keys(
            engine,
            metadata,
            table_names,
            declared_fks_by_table,
            samples_by_table,
            rules,
            inspector=inspector,
            schema=schema,
            row_counts_by_table=row_counts_by_table,
            max_scan_rows=max_scan_rows,
        )

        # Build Dependency Topology
        _, load_order, cycles, mermaid_dag = build_dependency_graph(
            table_names, declared_fks_by_table, inferred_fks_by_table
        )

        tables_profile: dict[str, dict[str, Any]] = {}
        topology_edges: list[dict[str, Any]] = []
        total_cols = 0

        for t in table_names:
            declared_pk = pk_by_table.get(t, [])
            pk_set = set(declared_pk)
            is_composite = len(declared_pk) > 1
            cols_meta = columns_meta_by_table.get(t, [])
            sample_rows_list = samples_by_table.get(t, [])

            fk_cols: set[str] = set()
            for fk in declared_fks_by_table.get(t, []):
                for c_col in fk.get("constrained_columns") or []:
                    fk_cols.add(c_col)
            for inf in inferred_fks_by_table.get(t, []):
                if inf.get("child_col"):
                    fk_cols.add(inf["child_col"])

            col_profiles: dict[str, dict[str, Any]] = {}
            for col_info in cols_meta:
                cname = col_info["name"]
                total_cols += 1
                col_prof, _ = profile_column(
                    table_name=t,
                    col_name=cname,
                    declared_type=str(col_info["type"]),
                    nullable=col_info.get("nullable", True),
                    is_pk=(cname in pk_set),
                    sample_rows_list=sample_rows_list,
                    rules=rules,
                    is_composite_pk=(is_composite and cname in pk_set),
                    is_fk=(cname in fk_cols),
                    dialect=dialect_name,
                )
                col_profiles[cname] = col_prof

            # Composite PK tuple-level duplicate check
            if is_composite and sample_rows_list and fc.is_rule_enabled("duplicate_key_values", rules):
                pk_tuples = [
                    tuple(r.get(c) for c in declared_pk)
                    for r in sample_rows_list
                    if all(r.get(c) is not None for c in declared_pk)
                ]
                if pk_tuples:
                    try:
                        tuple_counts = Counter(pk_tuples)
                    except TypeError:
                        tuple_counts = Counter(
                            tuple(json.dumps(v, sort_keys=True, default=str) if isinstance(v, (dict, list)) else v for v in pt)
                            for pt in pk_tuples
                        )
                    dup_rows = sum(cnt - 1 for cnt in tuple_counts.values() if cnt > 1)
                    if dup_rows > 0:
                        dup_rate = round(dup_rows / len(pk_tuples), 4)
                        first_pk = declared_pk[0]
                        if first_pk in col_profiles:
                            artifacts = fc.build_remediation_artifacts(
                                "duplicate_key_values",
                                t,
                                first_pk,
                                col_profiles[first_pk]["declared_type"],
                                rules_dict=rules,
                            )
                            pk_list_str = ", ".join(declared_pk)
                            col_profiles[first_pk]["flaws"].append({
                                "flaw_id": "duplicate_key_values",
                                "category": artifacts["category"],
                                "severity": artifacts["severity"],
                                "confidence": 1.0,
                                "affected_rate": dup_rate,
                                "evidence": (
                                    f"[duplicate_key_values] {dup_rows}/{len(pk_tuples)} ({dup_rate * 100:.1f}%) "
                                    f"sampled rows in composite primary key ({pk_list_str}) have duplicate key tuples"
                                ),
                                "remediation_advice": artifacts["remediation_advice"],
                                "dbt_sql_expr": artifacts["dbt_sql_expr"],
                                "diagnostic_sql": artifacts["diagnostic_sql"],
                            })

            # Check declared dangling FKs and record topology edges
            dangling_list: list[dict[str, Any]] = []
            for fk in declared_fks_by_table.get(t, []):
                c_cols = fk.get("constrained_columns") or []
                r_table = fk.get("referred_table")
                r_cols = fk.get("referred_columns") or []
                if c_cols and r_table and r_cols:
                    dang = check_dangling_fks(
                        engine,
                        metadata,
                        t,
                        c_cols[0],
                        r_table,
                        r_cols[0],
                        is_inferred=False,
                        schema=schema,
                        child_row_count=row_counts_by_table.get(t),
                        parent_row_count=row_counts_by_table.get(r_table),
                        max_scan_rows=max_scan_rows,
                    )
                    orphan_count = dang["orphan_row_count"] if dang else 0
                    distinct_orphans = dang["distinct_orphan_keys"] if dang else 0
                    edge_status = (
                        dang.get("status", "ORPHANED_RECORDS_DETECTED")
                        if dang
                        else "HEALTHY"
                    )
                    diag_sql = (
                        dang["diagnostic_sql"]
                        if dang
                        else (
                            f'SELECT c."{c_cols[0]}", COUNT(*) FROM "{t}" c '
                            f'LEFT JOIN "{r_table}" p ON c."{c_cols[0]}" = p."{r_cols[0]}" '
                            f'WHERE c."{c_cols[0]}" IS NOT NULL AND p."{r_cols[0]}" IS NULL GROUP BY 1;'
                        )
                    )
                    if dang:
                        dangling_list.append(dang)

                    topology_edges.append({
                        "child_table": t,
                        "child_col": c_cols[0],
                        "parent_table": r_table,
                        "parent_col": r_cols[0],
                        "relationship_type": "DECLARED_FK",
                        "confidence": 1.0,
                        "orphan_row_count": orphan_count,
                        "distinct_orphan_keys": distinct_orphans,
                        "status": edge_status,
                        "diagnostic_sql": diag_sql,
                    })

            # Append inferred dangling findings and record inferred topology edges
            for inf in inferred_fks_by_table.get(t, []):
                c_col = inf.get("child_col")
                p_table = inf.get("parent_table")
                p_col = inf.get("parent_col")
                conf = inf.get("confidence", 0.90)
                matched_dang = next(
                    (
                        d
                        for d in inferred_dangling.get(t, [])
                        if d["child_col"] == c_col
                        and d["parent_table"] == p_table
                        and d["parent_col"] == p_col
                    ),
                    None,
                )
                orphan_count = matched_dang["orphan_row_count"] if matched_dang else 0
                distinct_orphans = matched_dang["distinct_orphan_keys"] if matched_dang else 0
                edge_status = (
                    matched_dang.get("status", "ORPHANED_RECORDS_DETECTED")
                    if matched_dang
                    else "HEALTHY"
                )
                diag_sql = (
                    matched_dang["diagnostic_sql"]
                    if matched_dang
                    else (
                        f'SELECT c."{c_col}", COUNT(*) FROM "{t}" c '
                        f'LEFT JOIN "{p_table}" p ON c."{c_col}" = p."{p_col}" '
                        f'WHERE c."{c_col}" IS NOT NULL AND p."{p_col}" IS NULL GROUP BY 1;'
                    )
                )

                topology_edges.append({
                    "child_table": t,
                    "child_col": c_col,
                    "parent_table": p_table,
                    "parent_col": p_col,
                    "relationship_type": "INFERRED_SHADOW_FK",
                    "confidence": conf,
                    "orphan_row_count": orphan_count,
                    "distinct_orphan_keys": distinct_orphans,
                    "status": edge_status,
                    "diagnostic_sql": diag_sql,
                })

            dangling_list.extend(inferred_dangling.get(t, []))

            # DMS table-level blocker audit
            dms_blockers = audit_dms_table_blockers(
                t, declared_pk, col_profiles, dialect=dialect_name, rules=rules
            )

            row_count_est = row_counts_by_table.get(t)
            rows_sampled = len(sample_rows_list)
            tables_profile[t] = {
                "row_count_estimate": row_count_est,
                "row_sample_size": rows_sampled,
                "rows_sampled": rows_sampled,
                "is_sampled": bool(row_count_est is not None and row_count_est > rows_sampled),
                "table_readiness_score": 100,  # calculated below
                "declared_pk": declared_pk,
                "dms_blockers": dms_blockers,
                "declared_fks": declared_fks_by_table.get(t, []),
                "inferred_fks": inferred_fks_by_table.get(t, []),
                "dangling_fk_findings": dangling_list,
                "columns": col_profiles,
            }

        # FB-001: Read-only sequence lag check (PostgreSQL) — run BEFORE scoring
        sequence_lag_findings = check_sequence_lag(
            engine, table_names, columns_meta_by_table, schema=schema
        )

        # Pure pg_catalog PG 14 -> 17/18 upgrade checks (zero table scans)
        pg_upgrade_checks = check_pg_upgrade_catalog(engine, schema=schema)

        # Calculate overall scores and remediation efforts
        overall_score, readiness_grade, est_hours, blocker_counts = calculate_readiness_scores(
            tables_profile, bool(cycles), rules, sequence_lag_findings=sequence_lag_findings
        )
        effort_band = _effort_band(est_hours, blocker_counts.get("p0_blockers", 0))

        profile_data = {
            "metadata": {
                "schemafirst_version": "2.3.4",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "source_redacted_url": redacted_url,
                "dialect": dialect_name,
                "schema": schema,
                "sample_limit": sample_size,
                "sample_size_per_table": sample_size,
                "server_version": version_info["server_version"],
                "server_major_version": version_info["server_major_version"],
                "extended_support_alert": version_info["extended_support_alert"],
            },
            "executive_summary": {
                "overall_readiness_score": overall_score,
                "readiness_grade": readiness_grade,
                "total_tables": len(table_names),
                "total_columns": total_cols,
                "estimated_remediation_hours": est_hours,
                "effort_band": effort_band,
                "blocker_counts": blocker_counts,
                "sequence_lag_count": len(sequence_lag_findings),
            },
            "sequence_lag_findings": sequence_lag_findings,
            "pg_upgrade_checks": pg_upgrade_checks,
            "topology": {
                "load_order": load_order,
                "fk_cycle_warning": cycles,
                "mermaid_dag": mermaid_dag,
                "edges": topology_edges,
            },
            "tables": tables_profile,
        }

        if out_path:
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(profile_data, f, indent=2, default=str)

        return profile_data
    finally:
        engine.dispose()


if __name__ == "__main__":
    import sys
    target_db = sys.argv[1] if len(sys.argv) > 1 else "sqlite:///demo_legacy_council.db"
    out_file = sys.argv[2] if len(sys.argv) > 2 else "profile.json"
    p = run_profile(target_db, out_file)
    print(f"Audit completed: {p['executive_summary']['readiness_grade']} ({p['executive_summary']['overall_readiness_score']}/100)")
    print(f"Profile saved to {out_file}")
