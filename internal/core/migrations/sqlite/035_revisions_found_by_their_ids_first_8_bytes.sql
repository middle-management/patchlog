-- Migration: revisions found by their ids' first 8 bytes
-- Created: 2026-12-01T15:32:00Z
-- Checksum: b485c197a243a04a9601bb496f01e88bdeb5389de93353bb0a66901e048b4284
-- Chain: f4d2e09882eabea3c2f2bdf5015c9e20c70a2a4d645357150d43afebcde0cdcb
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
-- cliff"): revisions_by_id (id), on the whole 20-byte id, becomes
-- revisions_id8 (substr(id, 1, 8)), an expression (no column, nothing
-- for an insert to set), renamed to match revisions_res_id8. copyRows and
-- docRules (drafts in branches, purge reference checks, schema reads)
-- compare the key, then the whole id as +id, which no index answers, so
-- they take the key index. It never was unique. Building it reads
-- revisions once; the table isn't rebuilt.
DROP INDEX IF EXISTS revisions_by_id;
CREATE INDEX revisions_id8 ON revisions (substr(id, 1, 8));
