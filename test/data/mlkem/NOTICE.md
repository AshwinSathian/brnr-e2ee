# ML-KEM-1024 conformance data

Test data only; never shipped in the package. Only the ML-KEM-1024 cases are kept.

- `acvp-keygen-1024.json`, `acvp-encapdecap-1024.json`: NIST ACVP `ML-KEM-keyGen-FIPS203` and
  `ML-KEM-encapDecap-FIPS203` `internalProjection.json` from https://github.com/usnistgov/ACVP-Server
  (`gen-val/json-files/`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, fetched 2026-12-03),
  filtered to the `ML-KEM-1024` test groups. Work of the US Government, not subject to copyright in the US.
- `cctv-modulus-1024.txt.gz`, `cctv-strcmp-1024.txt`: C2SP CCTV
  (https://github.com/C2SP/CCTV, `ML-KEM/`, commit `b88c4b206254ac543df240097e0f1fcc6a664821`, fetched
  2026-12-03), copied unmodified. Licensed CC0 1.0. The `unluckysample` vectors are left out: CCTV
  generated them for FIPS 203 ipd key generation (`G(d)` without the `k` byte), so their `ek` does not
  match FIPS 203 final; noble and `node:crypto` both give a different key from the same `d ‖ z`.

The Wycheproof `mlkem_1024_*.json` files live in `../wycheproof/` (see its NOTICE.md).
