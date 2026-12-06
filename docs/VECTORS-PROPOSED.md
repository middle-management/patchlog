# Patch Log — proposed test vectors (unconfirmed candidates)

**Status: unconfirmed candidates**, computed independently from the v0.93 draft (SPEC.md, SERVICES.md, TOOLS.md), for the reference implementation to confirm. v0.93 puts `aud` in every grant's root block and wraps every key with X-Wing, so Addendum I now carries values the reference hasn't reproduced yet; §I.28 lists them, and the preface makes them normative only once it does. Every other value of Addendum I is the reference's and unchanged.

`patchlog-vectors-proposed.py` first validates the post-quantum primitives (Part 0), then reproduces every value of Addendum I, §I.1–§I.27, and checks that each occurs in the draft. It aborts on any mismatch, then prints this file. Dependencies are listed at its top (`cryptography`, `kyber-py`, `dilithium-py`; `biscuit-python` and `idna` as cross-checks). Conventions, keys and the IV `c0 c1 … cb` are Addendum I's.

## Primitives, validated

- **X-Wing** (`kyber-py` ML-KEM-768 + `cryptography` X25519 + hashlib SHA3-256/SHAKE256): the three vectors of draft-connolly-cfrg-xwing-kem-11's appendix (`pk`, `ct`, `ss`, and decapsulation), byte for byte.
- **HPKE base mode over X-Wing**: draft-ietf-hpke-pq's vector for `0x647a`/HKDF-SHA256 (`pkR`, `enc`, `shared_secret`, `key`, `base_nonce`, first ciphertext). Its AEAD is ChaCha20-Poly1305 (`0x0003`); no published vector uses §12.10's AES-256-GCM (`0x0002`) with X-Wing, but the key schedule doesn't depend on the AEAD beyond `Nk` = 32, and AES-256-GCM is OpenSSL's.
- **ML-KEM-768** and **ML-DSA-65**: NIST ACVP-Server's FIPS 203/204 `internalProjection.json` (with `--acvp DIR`: 70 ML-KEM-768 keyGen, encapsulation, decapsulation and encapsulation-key-check cases; 85 ML-DSA-65 keyGen and pure sigGen cases, deterministic and hedged, internal and external interface), and on every run against OpenSSL (the same keys from the same seeds, OpenSSL decapsulating `kyber-py`'s encapsulation and verifying `dilithium-py`'s signature).

## Candidates in Addendum I

Recomputed from the text alone, awaiting the reference:

- **`aud`** (T2's R1): I.4's root block and grant id `17yphznwrcb5vxbfnjvdeo77q5w5nakmy`; I.13's grant row (tag `-iz4RmjLwNzNFIIpEspLow`); I.14's token and narrowing revocation id `1zzz5eznxbb3ubat2ikg2cjowml37lpzw`; I.19's entries, range and JWE; I.20's grant line (1609 bytes, digest `1kst7ht6ezukll4hfkiuwbfe42pqppfsu`) and its two refusals; every I.21 token, `ops-2027`'s grant id `1gvqbp3ewqo2renj3kzciiqbmhyg2aipy`, and two new refused tokens (no `aud`, which is v0.92's I.14 token; `aud` `https://other.example`); I.22's events; all five I.24 rows; I.27's filtered range. I.13's grant row and I.27's range weren't in T2's list but carry the grant id too.
- **X-Wing** (T3's Q1–Q6): I.12 rewritten (recipient thumbprint `Y9DXiNG2SUvmblSMOCoX01QbQGRDhRBL2Eh_oy0euD0`, `eseed` `60 61 … 9f`, the three wraps, the signed `keyring` entry with `sig` `UIXcI-_yprY1xEo2ujFlwZLCWNJa1gKfg_DMMpczpje0yH2jU-dh0jj_0USxjsNlfELmuxMBD7rlctOyH51BDQ`, the envelope); I.17's envelope, total (3031 bytes, padded 3240), digests and the twelve refusals (the three lines and their padded tags are unchanged); I.4's `ML-DSA-65` signature (seed `e0 e1 … ff`, `kid` `key-2`) and its `401` for a 43-character `pub`.

## Underdetermined

The text defines every byte these vectors need: the X-Wing derandomized functions are the draft's, ML-DSA-65's `rnd` (32 zero bytes) is a vector input that §I.4 states, and verification doesn't depend on it. Still open:

- **§C.8, block versions.** The block `version` a conforming token carries isn't stated; §I.14 uses 3. A scope or public key needs Biscuit version 4 and a third-party block 5; §I.21 sets those.
- **§7.9's `key:` string.** `canonical([kid, pub])` is read with `pub` the key entry's base64url string, as the namespace document lists it (§I.26).
- **One IV, one `eseed`.** Addendum I seals every line of §I.17 under one `K_b` with the IV `c0 c1 … cb`, and makes every wrap of §I.12, the envelope included, with one `eseed`, so all share one encapsulated key. A real sealing draws a fresh IV per JWE (RFC 7518) and 64 fresh bytes per wrap; the shared prefixes show why.
