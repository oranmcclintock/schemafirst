-- ============================================================================
-- SchemaFirst Diagnostic SQL Pack: citizens
-- Target Database: Source Legacy Replica (sqlite)
-- Read-Only DBA Triage Queries
-- ============================================================================

-- Flaw: cp1252_encoding_ghosts [HIGH] on column "full_name"
-- Evidence: [cp1252_encoding_ghosts] 17/200 (8.5%) sampled rows contain UTF-8/CP1252 mojibake artifacts
-- Advice: Re-encode CP1252/Windows-1252 mojibake artifacts back to valid UTF-8 equivalents.
SELECT "full_name" FROM "citizens" WHERE "full_name" LIKE '%â%' OR "full_name" LIKE '%' || CHAR(65533) || '%';

-- Flaw: impossible_or_sentinel_date [WARN] on column "dob_str"
-- Evidence: [impossible_or_sentinel_date] 8/200 (4.0%) sampled rows in column 'dob_str' contain sentinel or impossible dates
-- Advice: Map legacy sentinel dates (1900-01-01, 9999-12-31) to NULL and enforce ISO-8601 calendar validation.
SELECT "dob_str" FROM "citizens" WHERE "dob_str" IN ('1900-01-01', '1970-01-01', '9999-12-31', '0000-00-00');

-- Flaw: mixed_date_locales [CRITICAL] on column "dob_str"
-- Evidence: [mixed_date_locales] Column 'dob_str' mixes date locales across 200/200 (100.0%) sampled rows (164 YYYY-MM-DD, 16 DD/MM/YYYY, 20 MM/DD/YYYY)
-- Advice: Cannot auto-parse ambiguous dates (e.g. 04/05/1990). Quarantine ambiguous rows and enforce ISO-8601.
SELECT "dob_str" FROM "citizens" WHERE "dob_str" IS NOT NULL AND ("dob_str" LIKE '%/%' OR "dob_str" GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]');

-- Flaw: postgres_null_byte_poison [CRITICAL] on column "legacy_notes"
-- Evidence: [postgres_null_byte_poison] 7/200 (3.5%) sampled rows contain ASCII NUL (0x00) bytes
-- Advice: Strip ASCII NUL (0x00) bytes at source/staging to prevent PostgreSQL wire termination and AWS DMS CDC replication task crashes.
SELECT "legacy_notes" FROM "citizens" WHERE INSTR("legacy_notes", CHAR(0)) > 0;

-- Flaw: shadow_uk_nino [CRITICAL] on column "legacy_notes"
-- Evidence: [shadow_uk_nino] 1/200 (0.5%) sampled rows in column 'legacy_notes' match UK National Insurance Number pattern
-- Advice: UK National Insurance Number detected in general text. Quarantine or tokenize under UK GDPR.
SELECT "legacy_notes" FROM "citizens" WHERE UPPER("legacy_notes") GLOB '*[A-Z][A-Z]*[0-9][0-9]*[0-9][0-9]*[0-9][0-9]*[A-D]*';

-- Flaw: shadow_nhs_number [CRITICAL] on column "legacy_notes"
-- Evidence: [shadow_nhs_number] 1/200 (0.5%) sampled rows in column 'legacy_notes' match Modulus-11 verified UK NHS Number pattern
-- Advice: UK NHS Number detected in general text. Quarantine under UK Data Protection Act.
SELECT "legacy_notes" FROM "citizens" WHERE "legacy_notes" GLOB '*[0-9][0-9][0-9]*[0-9][0-9][0-9]*[0-9][0-9][0-9][0-9]*';

-- Flaw: legacy_redaction_markers [WARN] on column "legacy_notes"
-- Evidence: [legacy_redaction_markers] 1/200 (0.5%) sampled rows in column 'legacy_notes' contain legacy redaction or deletion tombstones
-- Advice: Clean legacy manual redaction and GDPR tombstone markers.
SELECT "legacy_notes" FROM "citizens" WHERE UPPER("legacy_notes") LIKE '%REDACTED%' OR UPPER("legacy_notes") LIKE '%GDPR_DELETED%' OR UPPER("legacy_notes") LIKE '%DECEASED%' OR UPPER("legacy_notes") LIKE '%DO NOT CONTACT%' OR UPPER("legacy_notes") LIKE '%TEST TEST%' OR UPPER("legacy_notes") LIKE '%XXXX%';
