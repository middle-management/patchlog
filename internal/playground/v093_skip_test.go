package playground

// playgroundPreV093 is why the tests of the playground's own key handling
// skip: seal.js wraps keys with DHKEM(X25519) and opens unsigned keyring
// entries, the forms before v0.93. v0.93 wraps every key with X-Wing and
// signs keyring entries (§12.10, §E.2.3, §E.3.2), which seal.js doesn't
// implement yet: Node 22's WebCrypto, which these tests run it under, has
// no ML-KEM, and a browser without MLKEM768-X25519 needs a reviewed
// library (TOOLS §11). Until it does, the playground reads and writes
// public, private and at-rest namespaces only.
const playgroundPreV093 = "seal.js still wraps with DHKEM(X25519) and reads unsigned keyring entries; v0.93's X-Wing wraps and signed keyring entries (§12.10, §E.3.2) aren't implemented in the playground yet"
