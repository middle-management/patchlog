-- Migration: namespace authors and collected shared rows
-- Created: 2026-12-05T13:09:04Z
-- Checksum: 221bc1757954fe69d030f199dd0f7db541c81a8169d07d1f51896f35d141bde7
-- Chain: 3976c130a1114f82db4526605d2d4c0fd919da83293b61132cd00f62b2224642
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
-- What a namespace purge removes of the rows shared by all namespaces
-- (§5, §8.5 Shared storage, nspurge.go collectShared):
--
-- ns_authors: the authors each namespace's rows record (revisions, ns_log,
-- ns_config), as ns_grants records the grants of its entries. The trigger
-- adds the row as the namespace's first entry by the author is inserted:
-- a revision or a configuration row is written with an entry of its
-- namespace by the same author. It refuses an entry whose author was
-- removed meanwhile, which only an id cached before a purge can name; the
-- engine forgets its cached ids and writes again (isRemoved). Filled from
-- the rows there are: one pass over ns_log, ns_config and revisions.
--
-- An author no namespace refers to any more is removed as an update of
-- its row, which keeps its number: its name, the subject identifier,
-- becomes the number as a BLOB, which no name a request gives (TEXT)
-- equals. Deleting the row would make SQLite search revisions, ns_log and
-- ns_config, whose author columns are foreign keys without an index, and
-- would free the number for another author.
--
-- ref_floors: the highest number a removed row held, per table. A grant
-- stored after a removal is numbered above it (storeGrantBlocks), where
-- numbering from MAX(ref) would give the removed row's number again.
--
-- The authors and grants no namespace refers to now, those of namespaces
-- purged before (migration 033), are removed here.
CREATE TABLE IF NOT EXISTS ns_authors (
  author INTEGER NOT NULL,
  ns     INTEGER NOT NULL,
  PRIMARY KEY (author, ns)
) WITHOUT ROWID;
INSERT OR IGNORE INTO ns_authors (author, ns) SELECT DISTINCT author, ns FROM ns_log;
INSERT OR IGNORE INTO ns_authors (author, ns) SELECT DISTINCT author, ns FROM ns_config;
INSERT OR IGNORE INTO ns_authors (author, ns) SELECT DISTINCT v.author, r.ns FROM revisions v JOIN resources r ON r.res = v.res;
CREATE TRIGGER IF NOT EXISTS ns_log_first_author AFTER INSERT ON ns_log
  WHEN NOT EXISTS (SELECT 1 FROM ns_authors WHERE author = NEW.author AND ns = NEW.ns)
BEGIN
  SELECT RAISE(ABORT, 'patchlog: removed author') WHERE NOT EXISTS (SELECT 1 FROM authors WHERE author = NEW.author AND typeof(name) = 'text');
  INSERT INTO ns_authors (author, ns) VALUES (NEW.author, NEW.ns);
END;
CREATE TABLE IF NOT EXISTS ref_floors (name TEXT PRIMARY KEY, hi INTEGER NOT NULL);
INSERT INTO ref_floors (name, hi) SELECT 'grants', COALESCE(MAX(ref), 0) FROM grants WHERE true
  ON CONFLICT (name) DO UPDATE SET hi = MAX(hi, excluded.hi);
UPDATE authors SET name = CAST(author AS BLOB)
  WHERE typeof(name) = 'text' AND NOT EXISTS (SELECT 1 FROM ns_authors n WHERE n.author = authors.author);
DELETE FROM grants WHERE ref IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ns_grants n WHERE n.grant_ref = grants.ref);
