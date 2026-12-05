-- Migration: upgrade time recorded for grants from before aud
-- Created: 2026-12-05T21:05:19Z
-- Checksum: 710d0304eafba09fcfd560a66efc4f7f602a0def13f04fe164b0f3c3d2aec3ea
-- Chain: 3d90135fd0b0b61eb9e5cab7c452071d8345343d542467ca3b288951ac2a68b7
--
-- IMPORTANT: Do not modify this file after commit. The checksum above
-- tracks the integrity of this migration. Any changes will be detected
-- and may cause deployment issues.
--

-- The deployment's upgrade time (§C.1 Grants from before aud, v0.94):
-- when it first ran v0.93 or later, recorded once, here when this
-- migration first runs; earlier, whether it then held data from an
-- earlier draft (a namespace), so had accepted grants under one. A
-- database created at this version records earlier = 0, and accepts no
-- grant without aud (auth.go, audTransition).
CREATE TABLE IF NOT EXISTS upgrades (
  spec    TEXT    PRIMARY KEY,
  at      INTEGER NOT NULL,           -- Unix milliseconds
  earlier INTEGER NOT NULL
);
INSERT INTO upgrades (spec, at, earlier)
  SELECT '0.93', CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER), EXISTS (SELECT 1 FROM namespaces)
  WHERE true
  ON CONFLICT DO NOTHING;
