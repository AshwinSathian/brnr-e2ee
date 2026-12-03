# Wycheproof test vectors

`x25519_test.json`, `ed25519_test.json` and `xchacha20_poly1305_test.json` are copied unmodified from
Project Wycheproof (https://github.com/C2SP/wycheproof, `testvectors_v1/`, commit
`7a325932231bd7a724c791c8b0d65ea4d6d2f435`, fetched 2026-10-22).

`mlkem_1024_test.json`, `mlkem_1024_encaps_test.json`, `mlkem_1024_keygen_seed_test.json`,
`mlkem_1024_semi_expanded_decaps_test.json` and `chacha20_poly1305_test.json` are copied unmodified from the same directory at commit
`c0cfeee0654850a5f407628a00381e6e685227cd`, fetched 2026-12-03.

They are test data only, are never shipped in the package, and are licensed under the Apache License 2.0
(`LICENSE` in this directory). Copyright the Wycheproof authors.
