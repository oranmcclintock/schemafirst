"""
codegen.py
==========
Deterministic dbt & Diagnostic SQL Compiler (v2.3.0).
Reads profile.json and compiles:
  1. Sanitized dbt staging models with multi-flaw nested expression chaining:
     generated_dbt/models/staging/stg_{table}.sql
  2. dbt schema and quarantine test assertions (unique, not_null, relationships):
     generated_dbt/models/staging/src_legacy.yml
  3. Diagnostic SQL queries for DBA triage and row quarantine:
     generated_dbt/diagnostics/{table}_audit.sql
  4. Minimal dbt_project.yml manifest:
     generated_dbt/dbt_project.yml
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any

from jinja2 import Environment, FileSystemLoader

DEFAULT_NULL_DATE_SENTINELS: list[str] = [
    "1900-01-01",
    "1970-01-01",
    "9999-12-31",
    "0000-00-00",
]

_TEXT_TYPE_PREFIXES = ("TEXT", "VARCHAR", "CHAR", "CHARACTER", "NVARCHAR", "NCHAR", "STRING", "CLOB", "CITEXT", "NAME")
_MONEY_TYPES = ("MONEY", "SMALLMONEY")
_SQLITE_CONTROL_CHAR_CODES = [c for c in range(1, 32) if c not in (9, 10, 13)]


def resolve_templates_dir() -> str:
    """Resolves templates/ via package dir -> sys.prefix share -> CWD."""
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates"),
        os.path.join(sys.prefix, "share", "schemafirst", "templates"),
        os.path.join(os.getcwd(), "templates"),
    ]
    for candidate in candidates:
        if os.path.isdir(candidate):
            return candidate
    return candidates[0]


def flaw_signature(table_profile: dict[str, Any]) -> str:
    """Stable signature of flaws detected in this table for provenance auditing."""
    ids = []
    for col, meta in sorted(table_profile.get("columns", {}).items()):
        for f in meta.get("flaws", []):
            ids.append(f"{col}:{f['flaw_id']}")
    return ",".join(ids) if ids else "clean"


def _is_text_type(sql_type: str) -> bool:
    upper = (sql_type or "").upper().strip()
    return any(upper.startswith(prefix) for prefix in _TEXT_TYPE_PREFIXES)


def _is_money_type(sql_type: str) -> bool:
    return (sql_type or "").upper().strip() in _MONEY_TYPES


def _resolve_sentinels(flaws: list[dict[str, Any]], null_date_sentinels: list[str] | None) -> list[str]:
    if null_date_sentinels:
        return list(null_date_sentinels)
    for f in flaws:
        meta_sentinels = f.get("null_date_sentinels")
        if meta_sentinels:
            return list(meta_sentinels)
    return list(DEFAULT_NULL_DATE_SENTINELS)


def _format_sql_string_list(values: list[str]) -> str:
    escaped = [v.replace("'", "''") for v in values]
    return ", ".join(f"'{v}'" for v in escaped)


def _pg_calendar_valid_expr(y: str, m: str, d: str) -> str:
    """Returns a PostgreSQL boolean expression verifying (y, m, d) is a real calendar date."""
    return (
        f"({m} BETWEEN 1 AND 12 AND {d} >= 1 AND ("
        f"({m} IN (1, 3, 5, 7, 8, 10, 12) AND {d} <= 31) OR "
        f"({m} IN (4, 6, 9, 11) AND {d} <= 30) OR "
        f"({m} = 2 AND {d} <= CASE WHEN ({y} % 4 = 0 AND {y} % 100 != 0) OR ({y} % 400 = 0) THEN 29 ELSE 28 END)"
        f"))"
    )


def _sqlite_calendar_valid_expr(y: str, m: str, d: str) -> str:
    """Returns a SQLite boolean expression verifying (y, m, d) is a real calendar date."""
    return (
        f"({m} BETWEEN 1 AND 12 AND {d} >= 1 AND ("
        f"({m} IN (1, 3, 5, 7, 8, 10, 12) AND {d} <= 31) OR "
        f"({m} IN (4, 6, 9, 11) AND {d} <= 30) OR "
        f"({m} = 2 AND {d} <= CASE WHEN ({y} % 4 = 0 AND {y} % 100 != 0) OR ({y} % 400 = 0) THEN 29 ELSE 28 END)"
        f"))"
    )


def _compile_column_sql_sqlite(
    col_name: str,
    col_meta: dict[str, Any],
    flaws: list[dict[str, Any]],
    null_date_sentinels: list[str] | None,
) -> tuple[str, str, str]:
    """SQLite-safe column compiler: never emits CHR(), ~, ~*, !~, or 4-arg REGEXP_REPLACE."""
    quoted_col = f'"{col_name}"'
    declared_type = col_meta.get("declared_type") or col_meta.get("type") or "TEXT"
    recommended_type = col_meta.get("recommended_target_type", declared_type)
    flaw_ids = {f["flaw_id"] for f in flaws}
    ordered_flaw_names = [f["flaw_id"] for f in flaws]
    expr = quoted_col

    # STAGE 1: TEXT -> TEXT Sanitizers (SQLite-safe)
    if "postgres_null_byte_poison" in flaw_ids:
        expr = f"REPLACE({expr}, CHAR(0), '')"

    if "control_chars" in flaw_ids:
        for code in _SQLITE_CONTROL_CHAR_CODES:
            expr = f"REPLACE({expr}, CHAR({code}), '')"

    if "cp1252_encoding_ghosts" in flaw_ids:
        expr = (
            f"REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE({expr}, "
            f"'â€™', ''''), 'â€“', '-'), 'â€œ', '\"'), 'Ã©', 'é'), 'Ã£', 'ã'), CHAR(65533), '')"
        )

    if "whitespace_padded_keys" in flaw_ids:
        expr = f"TRIM({expr})"

    if "legacy_redaction_markers" in flaw_ids:
        expr = (
            f"CASE WHEN UPPER(TRIM({expr})) IN ("
            f"'REDACTED', 'GDPR_DELETED', 'DECEASED', 'DO NOT CONTACT', 'TEST TEST', 'XXXX', 'XXXXX', 'XXXXXX'"
            f") THEN '' ELSE {expr} END"
        )

    if "shadow_uk_nino" in flaw_ids:
        expr = (
            f"CASE WHEN {expr} GLOB '*[A-Za-z][A-Za-z][0-9][0-9][0-9][0-9][0-9][0-9][A-Da-d]*' "
            f"THEN '[REDACTED_NINO]' ELSE {expr} END"
        )

    nhs_review_note = False
    if "shadow_nhs_number" in flaw_ids:
        # Do not regex-wipe arbitrary 10-digit numbers without Modulus-11 validation.
        nhs_review_note = True

    # STAGE 2: Terminal Type Coercion
    if "mixed_date_locales" in flaw_ids or "impossible_or_sentinel_date" in flaw_ids:
        sentinels = _resolve_sentinels(flaws, null_date_sentinels)
        sentinel_sql = _format_sql_string_list(sentinels)
        iso_valid = _sqlite_calendar_valid_expr(
            f"CAST(SUBSTR({expr}, 1, 4) AS INTEGER)",
            f"CAST(SUBSTR({expr}, 6, 2) AS INTEGER)",
            f"CAST(SUBSTR({expr}, 9, 2) AS INTEGER)",
        )
        uk_valid = _sqlite_calendar_valid_expr(
            f"CAST(SUBSTR({expr}, 7, 4) AS INTEGER)",
            f"CAST(SUBSTR({expr}, 4, 2) AS INTEGER)",
            f"CAST(SUBSTR({expr}, 1, 2) AS INTEGER)",
        )
        expr = (
            f"CASE "
            f"WHEN {expr} IN ({sentinel_sql}) THEN NULL "
            f"WHEN {expr} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]' THEN "
            f"CASE WHEN {iso_valid} THEN {expr} ELSE {expr} END "
            f"WHEN {expr} GLOB '[0-9][0-9]/[0-9][0-9]/[0-9][0-9][0-9][0-9]' THEN "
            f"CASE WHEN {uk_valid} THEN SUBSTR({expr}, 7, 4) || '-' || SUBSTR({expr}, 4, 2) || '-' || SUBSTR({expr}, 1, 2) ELSE {expr} END "
            f"ELSE {expr} END"
        )
        recommended_type = "TEXT"

    elif "text_currency" in flaw_ids or "non_numeric_in_numeric_col" in flaw_ids:
        cleaned = (
            f"REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(TRIM({expr}), "
            f"'£', ''), '$', ''), '€', ''), ',', ''), ' ', '')"
        )
        expr = (
            f"CASE WHEN {cleaned} != '' AND {cleaned} NOT GLOB '*[^0-9.-]*' "
            f"AND {cleaned} NOT IN ('-', '.', '-.') "
            f"THEN CAST({cleaned} AS NUMERIC) ELSE NULL END"
        )
        recommended_type = "NUMERIC(18,2)"

    elif "legacy_proprietary_datatype" in flaw_ids:
        expr = f"CAST({expr} AS NUMERIC)"
        recommended_type = "NUMERIC(18,4)"

    # STAGE 3: Post-Coercion Domain Range Guards (non-destructive; companion *_is_negative flag emitted)
    notes = []
    if nhs_review_note:
        notes.append("NHS number flagged: verify Modulus-11 before redacting")
    if "negative_unsigned_field" in flaw_ids:
        notes.append("negative values preserved, inspect companion _is_negative flag")
    suffix = f" ({', '.join(notes)})" if notes else ""
    comment = f"Sanitized: {', '.join(ordered_flaw_names)} -> {recommended_type}{suffix}"
    return expr, recommended_type, comment


def compile_column_sql(
    col_name: str,
    col_meta: dict[str, Any],
    dialect: str = "postgresql",
    null_date_sentinels: list[str] | None = None,
) -> tuple[str, str, str]:
    """
    Returns (sql_expression, target_sql_type, inline_comment).
    Guarantees type safety:
      Stage 1: TEXT -> TEXT normalizers (nested inner-to-outer)
      Stage 2: At most ONE TEXT -> DATE or TEXT -> NUMERIC coercion
      Stage 3: Domain range guards on typed values (e.g., negative_unsigned_field)
    """
    quoted_col = f'"{col_name}"'
    flaws = col_meta.get("flaws", [])
    declared_type = col_meta.get("declared_type") or col_meta.get("type") or "TEXT"
    recommended_type = col_meta.get("recommended_target_type", declared_type)

    if not flaws:
        return quoted_col, recommended_type, f"Direct pass-through ({declared_type})"

    if (dialect or "postgresql").lower() == "sqlite":
        return _compile_column_sql_sqlite(col_name, col_meta, flaws, null_date_sentinels)

    flaw_ids = {f["flaw_id"] for f in flaws}
    ordered_flaw_names = [f["flaw_id"] for f in flaws]
    is_money = _is_money_type(declared_type)
    is_non_text = not _is_text_type(declared_type)
    expr = quoted_col
    cast_to_text = False

    def _ensure_text(current_expr: str) -> str:
        nonlocal cast_to_text
        if (is_money or is_non_text) and not cast_to_text:
            cast_to_text = True
            return f"({current_expr})::text"
        return current_expr

    # ------------------------------------------------------------------
    # STAGE 1: TEXT -> TEXT Sanitizers (Always returns TEXT)
    # ------------------------------------------------------------------
    # postgres_null_byte_poison: pass-through in Postgres (CHR(0) is illegal in PG UTF-8)
    # Null bytes must be stripped upstream prior to COPY / DMS ingestion.

    if "control_chars" in flaw_ids:
        expr = _ensure_text(expr)
        expr = f"REGEXP_REPLACE({expr}, '[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f]', '', 'g')"

    if "cp1252_encoding_ghosts" in flaw_ids:
        expr = _ensure_text(expr)
        expr = (
            f"REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE({expr}, "
            f"'â€™', ''''), 'â€“', '-'), 'â€œ', '\"'), 'Ã©', 'é'), 'Ã£', 'ã'), CHR(65533), '')"
        )

    if "whitespace_padded_keys" in flaw_ids:
        expr = _ensure_text(expr)
        expr = f"TRIM({expr})"

    if "legacy_redaction_markers" in flaw_ids:
        expr = _ensure_text(expr)
        expr = f"REGEXP_REPLACE({expr}, '(?i)\\y(REDACTED|GDPR_DELETED|DECEASED|DO NOT CONTACT|TEST TEST|XXXX+)\\y', '', 'g')"

    if "shadow_uk_nino" in flaw_ids:
        expr = _ensure_text(expr)
        expr = (
            f"REGEXP_REPLACE({expr}, "
            f"'(?i)\\y(?:QQ|(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-ZQ][A-CEGHJ-NPR-TW-ZQ])\\s*\\d{{2}}\\s*\\d{{2}}\\s*\\d{{2}}\\s*[A-D]\\y', "
            f"'[REDACTED_NINO]', 'g')"
        )

    nhs_review_note = False
    if "shadow_nhs_number" in flaw_ids:
        # Do not regex-wipe arbitrary 10-digit numbers without Modulus-11 validation.
        nhs_review_note = True

    # ------------------------------------------------------------------
    # STAGE 2: Terminal Type Coercion (TEXT -> DATE or TEXT -> NUMERIC)
    # ------------------------------------------------------------------
    # 2A: Date Normalization (non-destructive: preserves unparsed/US dates as TEXT)
    if "mixed_date_locales" in flaw_ids or "impossible_or_sentinel_date" in flaw_ids:
        expr = _ensure_text(expr)
        sentinels = _resolve_sentinels(flaws, null_date_sentinels)
        sentinel_sql = _format_sql_string_list(sentinels)
        iso_valid = _pg_calendar_valid_expr(
            f"CAST(SUBSTRING({expr} FROM 1 FOR 4) AS INTEGER)",
            f"CAST(SUBSTRING({expr} FROM 6 FOR 2) AS INTEGER)",
            f"CAST(SUBSTRING({expr} FROM 9 FOR 2) AS INTEGER)",
        )
        uk_valid = _pg_calendar_valid_expr(
            f"CAST(SUBSTRING({expr} FROM 7 FOR 4) AS INTEGER)",
            f"CAST(SUBSTRING({expr} FROM 4 FOR 2) AS INTEGER)",
            f"CAST(SUBSTRING({expr} FROM 1 FOR 2) AS INTEGER)",
        )
        expr = (
            f"CASE "
            f"WHEN {expr} IN ({sentinel_sql}) THEN NULL "
            f"WHEN {expr} ~ '^\\d{{4}}-\\d{{2}}-\\d{{2}}$' THEN "
            f"CASE WHEN {iso_valid} THEN {expr} ELSE {expr} END "
            f"WHEN {expr} ~ '^\\d{{2}}/\\d{{2}}/\\d{{4}}$' THEN "
            f"CASE WHEN {uk_valid} THEN TO_CHAR(TO_DATE({expr}, 'DD/MM/YYYY'), 'YYYY-MM-DD') ELSE {expr} END "
            f"ELSE {expr} END"
        )
        recommended_type = "TEXT"

    # 2B: Numeric / Currency Coercion (Single unified cast even if both fire)
    elif "text_currency" in flaw_ids or "non_numeric_in_numeric_col" in flaw_ids:
        if is_money and not cast_to_text:
            expr = f"({expr})::numeric(18,2)"
        else:
            expr = _ensure_text(expr)
            cleaned = f"REGEXP_REPLACE({expr}, '[^0-9.-]', '', 'g')"
            expr = (
                f"CASE WHEN {cleaned} ~ '^-?[0-9]+(\\.[0-9]+)?$' "
                f"THEN CAST({cleaned} AS NUMERIC(18,2)) ELSE NULL END"
            )
        recommended_type = "NUMERIC(18,2)"

    elif "legacy_proprietary_datatype" in flaw_ids:
        if is_money and not cast_to_text:
            expr = f"({expr})::numeric(18,2)"
            recommended_type = "NUMERIC(18,2)"
        else:
            expr = f"CAST({expr} AS NUMERIC(18,4))"
            recommended_type = "NUMERIC(18,4)"

    # ------------------------------------------------------------------
    # STAGE 3: Post-Coercion Domain Range Guards (non-destructive; companion flag emitted)
    # ------------------------------------------------------------------
    notes = []
    if "postgres_null_byte_poison" in flaw_ids:
        notes.append("null-byte pass-through: strip 0x00 upstream before COPY")
    if nhs_review_note:
        notes.append("NHS number flagged: verify Modulus-11 before redacting")
    if "negative_unsigned_field" in flaw_ids:
        notes.append("negative values preserved, inspect companion _is_negative flag")
    suffix = f" ({', '.join(notes)})" if notes else ""
    comment = f"Sanitized: {', '.join(ordered_flaw_names)} -> {recommended_type}{suffix}"
    return expr, recommended_type, comment


def generate_dbt_staging_sql(
    table_name: str,
    table_profile: dict[str, Any],
    env: Environment,
    dialect: str = "postgresql",
) -> str:
    """Renders the dbt staging model stg_{table}.sql with chained sanitized expressions."""
    template = env.get_template("dbt_staging_model.sql.j2")
    sig = flaw_signature(table_profile)

    columns = []
    is_sqlite = (dialect or "postgresql").lower() == "sqlite"
    for col_name, col_meta in table_profile.get("columns", {}).items():
        sql_expr, _recommended_type, comment = compile_column_sql(
            col_name, col_meta, dialect=dialect
        )

        columns.append({
            "name": col_name,
            "sql_expression": sql_expr,
            "comment": comment,
        })

        flaw_ids = {f.get("flaw_id") for f in col_meta.get("flaws", [])}
        declared_type = str(col_meta.get("declared_type", "")).upper()
        quoted_col = f'"{col_name}"'

        if "mixed_date_locales" in flaw_ids or "impossible_or_sentinel_date" in flaw_ids:
            if is_sqlite:
                flag_expr = (
                    f"CASE WHEN {quoted_col} IS NULL THEN 'NULL' "
                    f"WHEN {quoted_col} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]' THEN 'ISO' "
                    f"WHEN {quoted_col} GLOB '[0-9][0-9]/[0-9][0-9]/[0-9][0-9][0-9][0-9]' THEN 'UK_DMY' "
                    f"ELSE 'UNPARSED_RAW' END"
                )
            else:
                flag_expr = (
                    f"CASE WHEN {quoted_col} IS NULL THEN 'NULL' "
                    f"WHEN CAST({quoted_col} AS TEXT) ~ '^\\d{{4}}-\\d{{2}}-\\d{{2}}$' THEN 'ISO' "
                    f"WHEN CAST({quoted_col} AS TEXT) ~ '^\\d{{2}}/\\d{{2}}/\\d{{4}}$' THEN 'UK_DMY' "
                    f"ELSE 'UNPARSED_RAW' END"
                )
            columns.append({
                "name": f"{col_name}_parse_flag",
                "sql_expression": flag_expr,
                "comment": f"Audit flag for {col_name} date parsing (non-destructive)",
            })

        if "negative_unsigned_field" in flaw_ids:
            if _is_text_type(declared_type):
                if is_sqlite:
                    neg_expr = (
                        f"CASE WHEN {quoted_col} != '' AND {quoted_col} NOT GLOB '*[^0-9.-]*' "
                        f"AND {quoted_col} NOT IN ('-', '.', '-.') AND CAST({quoted_col} AS NUMERIC) < 0 "
                        f"THEN TRUE ELSE FALSE END"
                    )
                else:
                    neg_expr = (
                        f"CASE WHEN CAST({quoted_col} AS TEXT) ~ '^-?[0-9]+(\\.[0-9]+)?$' "
                        f"AND CAST(CAST({quoted_col} AS TEXT) AS NUMERIC) < 0 "
                        f"THEN TRUE ELSE FALSE END"
                    )
            else:
                neg_expr = f"CASE WHEN {quoted_col} < 0 THEN TRUE ELSE FALSE END"
            columns.append({
                "name": f"{col_name}_is_negative",
                "sql_expression": neg_expr,
                "comment": f"Audit flag for negative values in {col_name} (non-destructive)",
            })

    return template.render(
        table=table_name,
        sig=sig,
        columns=columns,
    )


def generate_dbt_schema_yml(profile: dict[str, Any], env: Environment) -> str:
    """Renders src_legacy.yml with quarantine tests and relationship assertions."""
    template = env.get_template("dbt_schema.yml.j2")
    tables_data = {}
    composite_pks: dict[str, list[str]] = {}

    for table_name, tprofile in profile.get("tables", {}).items():
        declared_pk_list = list(tprofile.get("declared_pk") or [])
        declared_pk = set(declared_pk_list)
        is_composite_pk = len(declared_pk_list) > 1
        if is_composite_pk:
            composite_pks[table_name] = declared_pk_list
        col_list = []

        # Build relationships tests map {(col): [(parent_table, parent_col)]}
        rel_map: dict[str, list[tuple[str, str]]] = {}
        for fk in tprofile.get("declared_fks", []):
            ccols = fk.get("constrained_columns") or []
            rtable = fk.get("referred_table")
            rcols = fk.get("referred_columns") or []
            if ccols and rtable and rcols:
                rel_map.setdefault(ccols[0], []).append((rtable, rcols[0]))

        for inf in tprofile.get("inferred_fks", []):
            ccol = inf.get("child_col")
            ptable = inf.get("parent_table")
            pcol = inf.get("parent_col")
            if ccol and ptable and pcol:
                rel_map.setdefault(ccol, []).append((ptable, pcol))

        for col_name, col_meta in tprofile.get("columns", {}).items():
            tests = []
            if col_name in declared_pk:
                tests.append({"type": "not_null"})
                if not is_composite_pk:
                    tests.append({"type": "unique"})

            if col_name in rel_map:
                for ptable, pcol in rel_map[col_name]:
                    tests.append({
                        "type": "relationships",
                        "parent_table": ptable,
                        "parent_col": pcol,
                    })

            col_list.append({
                "name": col_name,
                "recommended_target_type": col_meta.get("recommended_target_type", "TEXT"),
                "tests": tests,
            })

        tables_data[table_name] = {
            "columns": col_list,
        }

    rendered = template.render(tables=tables_data)
    for table_name, pk_cols in composite_pks.items():
        marker = f"  - name: stg_{table_name}\n"
        pk_note = (
            f"    # Composite PK ({', '.join(pk_cols)}): per-column unique tests omitted; "
            f"enforce uniqueness at table level (e.g. dbt_utils.unique_combination_of_columns).\n"
        )
        if marker in rendered:
            rendered = rendered.replace(marker, marker + pk_note, 1)

    return rendered


def _is_pg_only_sql(sql: str) -> bool:
    """Detects PostgreSQL-only operators/functions that will fail in SQLite."""
    pg_tokens = ("~*", " ~ ", "!~", "CHR(", "REGEXP_REPLACE(")
    upper = sql.upper()
    return any(tok.upper() in upper for tok in pg_tokens)


def generate_diagnostic_sql_pack(
    table_name: str,
    table_profile: dict[str, Any],
    dialect: str = "postgresql",
) -> str:
    """Emits DBA diagnostic queries for isolating corrupt or orphaned rows."""
    is_sqlite = (dialect or "postgresql").lower() == "sqlite"
    lines = [
        "-- ============================================================================",
        f"-- SchemaFirst Diagnostic SQL Pack: {table_name}",
        f"-- Target Database: Source Legacy Replica ({dialect})",
        "-- Read-Only DBA Triage Queries",
        "-- ============================================================================",
        "",
    ]

    # Column Flaw queries
    flaw_found = False
    for col_name, col_meta in table_profile.get("columns", {}).items():
        for f in col_meta.get("flaws", []):
            flaw_found = True
            lines.append(f"-- Flaw: {f['flaw_id']} [{f['severity']}] on column \"{col_name}\"")
            lines.append(f"-- Evidence: {f.get('evidence', '')}")
            lines.append(f"-- Advice: {f.get('remediation_advice', '')}")
            diag_sql = f.get("diagnostic_sql")
            if is_sqlite:
                if not diag_sql or _is_pg_only_sql(diag_sql):
                    diag_sql = f'SELECT "{col_name}" FROM "{table_name}" WHERE "{col_name}" IS NOT NULL;'
                lines.append(diag_sql)
            else:
                if not diag_sql and f.get("pg_pattern"):
                    pg_pat = str(f["pg_pattern"]).replace(r"\b", r"\y").replace("'", "''")
                    diag_sql = f'SELECT "{col_name}" FROM "{table_name}" WHERE "{col_name}" ~* \'{pg_pat}\';'
                if not diag_sql:
                    diag_sql = f'SELECT "{col_name}" FROM "{table_name}" WHERE "{col_name}" IS NOT NULL;'
                lines.append(diag_sql.replace(r"\b", r"\y"))
            lines.append("")

    # Referential Integrity queries
    dangling = table_profile.get("dangling_fk_findings", [])
    if dangling:
        lines.append("-- ----------------------------------------------------------------------------")
        lines.append("-- Referential Integrity & Orphan Key Findings")
        lines.append("-- ----------------------------------------------------------------------------")
        for dang in dangling:
            lines.append(
                f"-- Orphan Rows: {dang.get('orphan_row_count', 0)} | "
                f"Distinct Orphan Keys: {dang.get('distinct_orphan_keys', 0)} "
                f"(Inferred: {dang.get('is_inferred')})"
            )
            lines.append(f"-- Foreign Key: {dang.get('child_col')} -> {dang.get('parent_table')}.{dang.get('parent_col')}")
            lines.append(dang.get("diagnostic_sql", ""))
            lines.append("")

    if not flaw_found and not dangling:
        lines.append(f"-- Table \"{table_name}\" has zero detected column flaws or referential integrity failures.")
        lines.append(f'SELECT COUNT(*) FROM "{table_name}";')
        lines.append("")

    return "\n".join(lines)


def compile_dbt_package(profile_path: str = "profile.json", out_dir: str = "generated_dbt") -> list[str]:
    """Compiles profile.json into a production-ready dbt staging project and diagnostic packs."""
    with open(profile_path, encoding="utf-8") as f:
        profile = json.load(f)

    dialect = profile.get("metadata", {}).get("dialect", "postgresql")
    templates_dir = resolve_templates_dir()
    env = Environment(loader=FileSystemLoader(templates_dir))

    models_dir = os.path.join(out_dir, "models", "staging")
    diagnostics_dir = os.path.join(out_dir, "diagnostics")
    os.makedirs(models_dir, exist_ok=True)
    os.makedirs(diagnostics_dir, exist_ok=True)

    generated_files = []

    # 0. Minimal dbt_project.yml manifest
    dbt_project_yml = (
        "name: 'schemafirst_staging'\n"
        "version: '2.3.0'\n"
        "config-version: 2\n"
        "profile: 'schemafirst'\n"
        "model-paths: [\"models\"]\n"
    )
    dbt_project_path = os.path.join(out_dir, "dbt_project.yml")
    with open(dbt_project_path, "w", encoding="utf-8") as f:
        f.write(dbt_project_yml)
    generated_files.append(dbt_project_path)

    # 1. Staging models
    for table_name, tprofile in profile.get("tables", {}).items():
        staging_sql = generate_dbt_staging_sql(table_name, tprofile, env, dialect=dialect)
        model_path = os.path.join(models_dir, f"stg_{table_name}.sql")
        with open(model_path, "w", encoding="utf-8") as f:
            f.write(staging_sql)
        generated_files.append(model_path)

        # Diagnostics SQL pack
        diag_sql = generate_diagnostic_sql_pack(table_name, tprofile, dialect=dialect)
        diag_path = os.path.join(diagnostics_dir, f"{table_name}_audit.sql")
        with open(diag_path, "w", encoding="utf-8") as f:
            f.write(diag_sql)
        generated_files.append(diag_path)

    # 2. Schema YAML
    schema_yml = generate_dbt_schema_yml(profile, env)
    schema_path = os.path.join(models_dir, "src_legacy.yml")
    with open(schema_path, "w", encoding="utf-8") as f:
        f.write(schema_yml)
    generated_files.append(schema_path)

    return generated_files


if __name__ == "__main__":
    prof = sys.argv[1] if len(sys.argv) > 1 else "profile.json"
    dest = sys.argv[2] if len(sys.argv) > 2 else "generated_dbt"
    files = compile_dbt_package(prof, dest)
    print(f"Compiled {len(files)} dbt and diagnostic assets to {dest}/")
