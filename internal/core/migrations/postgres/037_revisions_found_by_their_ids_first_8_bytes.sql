-- Migration: revisions found by their ids' first 8 bytes
-- Created: 2026-12-01T15:32:00Z
-- Checksum: b694ede6e212ba515a27b47c4e0bd7af607beef22a5029c52a53a5160dbf7920
-- Chain: 2962f8c4a1f2cfd65d6d08bb53c1178473701cec48ebebb182549b5fbf488ea0
--
-- IMPORTANT: Do not modify this file after commit. The checksum above
-- tracks the integrity of this migration. Any changes will be detected
-- and may cause deployment issues.
--

-- current.sql: Development-only migration file
-- 
-- This file is automatically applied in development environments.
-- When ready for production, commit this as a numbered migration file (NNN_name.sql)
-- and clear this file.
--
-- Example usage:
-- ALTER TABLE users ADD COLUMN new_feature_flag BOOLEAN DEFAULT false;
-- Revisions found by id across resources by the id's first 8 bytes
-- (dialect.go idKeySQL, docs/capacity/storage/README.md "The memory
-- cliff"): revisions_by_id (id), on the whole 20-byte id, 40 bytes an
-- index entry, becomes revisions_id8 on the key alone, the id's first 8
-- bytes as a bigint (an expression: no column, nothing for an insert to
-- set), 16 bytes an entry; renamed to match revisions_res_id8. copyRows
-- and docRules (drafts in branches, purge reference checks, schema reads)
-- compare the key, then the whole id. It never was unique.
--
-- Building the index reads revisions once, under a lock that holds writes
-- back for as long; the old one is dropped after, so lookups have an index
-- throughout. ANALYZE gives the expression its statistics, which an
-- upgraded database would otherwise lack until autovacuum's next.
CREATE INDEX IF NOT EXISTS revisions_id8 ON revisions ((('x' || encode(substr(id, 1, 8), 'hex'))::bit(64)::bigint));
DROP INDEX IF EXISTS revisions_by_id;
ANALYZE revisions;
