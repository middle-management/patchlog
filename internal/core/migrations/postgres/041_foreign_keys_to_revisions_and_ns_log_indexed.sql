-- Migration: foreign keys to revisions and ns_log indexed
-- Created: 2026-12-25T19:40:31Z
-- Checksum: 194f34af04441609fc03016e5124328b7bd9e1e34006b57b7ffb3b84eac3bb7e
-- Chain: 36416732542de057718cd5df9952a1ef9f2e71c8c43d3f51c15dc22ae50ad2ea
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
-- ALTER TABLE users ADD COLUMN new_feature_flag BOOLEAN DEFAULT false;-- The foreign keys to revisions and ns_log a delete checks once per row it
-- removes: without an index on the referencing column each check scans the
-- whole table, every namespace's rows, so a namespace purge (nspurge.go)
-- took time in its revisions times the deployment's head_history rows.
CREATE INDEX IF NOT EXISTS head_history_target_seq ON head_history (target_seq);
CREATE INDEX IF NOT EXISTS head_history_ns_seq ON head_history (ns_seq);
CREATE INDEX IF NOT EXISTS blobs_ref_seq ON blobs (ref_seq);
