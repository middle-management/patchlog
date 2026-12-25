-- Migration: purged namespaces removed in background
-- Created: 2026-12-25T20:36:12Z
-- Checksum: a53b961d828b0909fb345f9b44693b74e50bc52833f3cdfd5dd4181c3e7900e3
-- Chain: ba8437ee6001026c4acee97d020b5d640d3a2c6fdb3f807ffc6e7e7fc2351cbc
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
-- The purged namespaces with rows left to remove (§8.5; purgeremoval.go):
-- a purge queues its namespace in the transaction that commits it, and
-- the leader removes the rest in short transactions, then the queue's row.
-- What reads across namespaces leaves out the ones queued here.
CREATE TABLE IF NOT EXISTS purge_removals (ns bigint PRIMARY KEY REFERENCES namespaces);
-- Purges before this one left the uploaders' names.
DELETE FROM blob_uploaders WHERE ns IN (SELECT ns FROM namespaces WHERE purged = 1);
