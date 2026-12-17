-- ============================================================================
-- SchemaFirst Diagnostic SQL Pack: payment_transactions
-- Target Database: Source Legacy Replica (sqlite)
-- Read-Only DBA Triage Queries
-- ============================================================================

-- Flaw: mixed_date_locales [CRITICAL] on column "payment_date"
-- Evidence: [mixed_date_locales] Column 'payment_date' mixes date locales across 1000/1000 (100.0%) sampled rows (750 YYYY-MM-DD, 125 DD/MM/YYYY, 125 MM/DD/YYYY)
-- Advice: Cannot auto-parse ambiguous dates (e.g. 04/05/1990). Quarantine ambiguous rows and enforce ISO-8601.
SELECT "payment_date" FROM "payment_transactions" WHERE "payment_date" IS NOT NULL AND ("payment_date" LIKE '%/%' OR "payment_date" GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]');

-- Flaw: text_currency [WARN] on column "amount_paid"
-- Evidence: [text_currency] 1000/1000 (100.0%) sampled rows contain formatted currency strings
-- Advice: Strip formatting currency symbols/suffixes and cast text values to NUMERIC(18,2).
SELECT "amount_paid" FROM "payment_transactions" WHERE "amount_paid" LIKE '%$%' OR "amount_paid" LIKE '%£%' OR "amount_paid" LIKE '%€%' OR UPPER("amount_paid") LIKE '%USD%' OR UPPER("amount_paid") LIKE '%EUR%' OR UPPER("amount_paid") LIKE '%GBP%';

-- Flaw: postgres_null_byte_poison [CRITICAL] on column "remittance_memo"
-- Evidence: [postgres_null_byte_poison] 34/1000 (3.4%) sampled rows contain ASCII NUL (0x00) bytes
-- Advice: Strip ASCII NUL (0x00) bytes at source/staging to prevent PostgreSQL wire termination and AWS DMS CDC replication task crashes.
SELECT "remittance_memo" FROM "payment_transactions" WHERE INSTR("remittance_memo", CHAR(0)) > 0;
