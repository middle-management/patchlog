-- Migration: namespace authors and collected shared rows
-- Created: 2026-12-05T13:09:04Z
-- Checksum: fe08eaf6d0317e152de1cd24309cb3bbb983e8bd17c25f18be0fb1e8ce487044
-- Chain: 9f54e0f931ab69f1513a86df010e96b2310f0db150e3ac79ca486e3114b6b5a1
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
-- namespace by the same author. Filled from the rows there are: one pass
-- over ns_log, ns_config and revisions.
--
-- The foreign keys of revisions.author, ns_log.author and ns_config.author
-- go (a catalog change): no index answers them, so deleting an author
-- would search the three tables. The trigger guards instead: a
-- namespace's first entry by an author, or under a grant, locks that row
-- (FOR KEY SHARE), and is refused with a serialization failure if the row
-- was removed meanwhile; a purge locks the rows it may remove FOR UPDATE
-- before it decides. The engine then forgets its cached author ids and
-- runs the write again (isRemoved). Authors and grants are numbered by
-- identity columns, so a removed row's number is never given again.
--
-- The authors and grants no namespace refers to now, those of namespaces
-- purged before (migration 035), are removed here.
CREATE TABLE IF NOT EXISTS ns_authors (
  author bigint NOT NULL,
  ns     bigint NOT NULL,
  PRIMARY KEY (author, ns)
);
INSERT INTO ns_authors (author, ns) SELECT DISTINCT author, ns FROM ns_log ON CONFLICT DO NOTHING;
INSERT INTO ns_authors (author, ns) SELECT DISTINCT author, ns FROM ns_config ON CONFLICT DO NOTHING;
INSERT INTO ns_authors (author, ns) SELECT DISTINCT v.author, r.ns FROM revisions v JOIN resources r ON r.res = v.res ON CONFLICT DO NOTHING;
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT conrelid::regclass AS tbl, conname FROM pg_constraint
      WHERE contype = 'f' AND confrelid = 'authors'::regclass LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', c.tbl, c.conname);
  END LOOP;
END $$;

CREATE OR REPLACE FUNCTION ns_log_firsts() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.grant_ref IS NOT NULL THEN
    INSERT INTO ns_grants (grant_ref, ns, first_seq) VALUES (NEW.grant_ref, NEW.ns, NEW.seq) ON CONFLICT DO NOTHING;
    IF FOUND THEN
      PERFORM 1 FROM grants WHERE ref = NEW.grant_ref FOR KEY SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'patchlog: removed grant %', NEW.grant_ref USING ERRCODE = '40001';
      END IF;
    END IF;
  END IF;
  INSERT INTO ns_authors (author, ns) VALUES (NEW.author, NEW.ns) ON CONFLICT DO NOTHING;
  IF FOUND THEN
    PERFORM 1 FROM authors WHERE author = NEW.author FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'patchlog: removed author %', NEW.author USING ERRCODE = '40001';
    END IF;
  END IF;
  UPDATE ns_config SET first_seq = NEW.seq WHERE seq = NEW.config_seq AND ns = NEW.ns AND first_seq IS NULL;
  RETURN NULL;
END $$;

DELETE FROM authors a WHERE NOT EXISTS (SELECT 1 FROM ns_authors n WHERE n.author = a.author);
DELETE FROM grants g WHERE g.ref IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ns_grants n WHERE n.grant_ref = g.ref);
