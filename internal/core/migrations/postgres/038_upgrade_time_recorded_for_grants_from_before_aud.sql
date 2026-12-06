-- Migration: upgrade time recorded for grants from before aud
-- Created: 2026-12-05T21:05:19Z
-- Checksum: 03270fbea98d9f09127a0b505d75670f2094e1d4ceea8e7becc32822bfae919f
-- Chain: 38c62b7d7a6905a13bd776e02b82b5e9d03390b750a9705efab571f4bcecfe3e
--
-- IMPORTANT: Do not modify this file after commit. The checksum above
-- tracks the integrity of this migration. Any changes will be detected
-- and may cause deployment issues.
--

-- The deployment's upgrade time (§C.1 Grants from before aud, v0.94):
-- when it first ran v0.93 or later, recorded once, here when this
-- migration first runs; earlier, whether it then held data from an
-- earlier draft (a namespace), so had accepted grants under one. A
-- database created at this version records earlier = false, and accepts
-- no grant without aud (auth.go, audTransition).
CREATE TABLE IF NOT EXISTS upgrades (
  spec    text    PRIMARY KEY,
  at      bigint  NOT NULL,           -- Unix milliseconds
  earlier boolean NOT NULL
);
INSERT INTO upgrades (spec, at, earlier)
  SELECT '0.93', (extract(epoch FROM clock_timestamp()) * 1000)::bigint, EXISTS (SELECT 1 FROM namespaces)
  ON CONFLICT DO NOTHING;
