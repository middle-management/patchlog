-- Migration: drop revisions rules
-- Created: 2026-12-06T09:09:02Z
-- Checksum: c567d5d98de05b625044f0a97526b7b746fa04aed43819bd6b951c06715cf74c
-- Chain: 22a98bb03fe8825e5d6d77b525788c20228de706a0d69a7f73e13ef6454c3ddf
--
-- IMPORTANT: Do not modify this file after commit. The checksum above
-- tracks the integrity of this migration. Any changes will be detected
-- and may cause deployment issues.
--

-- revisions.rules recorded the schema rules a revision was written under
-- (v0.73), which select nothing since every schema compiles under this
-- version (§6.1): no code reads or writes it.
ALTER TABLE revisions DROP COLUMN rules;
