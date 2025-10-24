# Third‑Party Licenses and Notices

This project vendors a minimal subset of the following libraries:

---

## Bouncy Castle (Java)

- Repository (mirror): https://github.com/bcgit/bc-java/tree/main
- Description: Bouncy Castle Java Distribution. We vendor specific classes
  (Repackaged and adapted to run without the full BC API.):
  - `Argon2BytesGenerator`
  - `Poly1305`
- License: MIT (MIT X Consortium style). The full license text is provided at:
  - `LICENSES/BouncyCastle.md`
- Notes:
  - The upstream repository indicates this is not the FIPS version.
  - Website for downloads, docs, discussions: https://www.bouncycastle.org/

---

## alphazero/Blake2b

- Repository: https://github.com/alphazero/Blake2b
- Description: Java implementation of the BLAKE2b cryptographic hash.
- License: CC0‑1.0 (Public Domain). See the repository’s LICENSE/COPYING files or
  https://creativecommons.org/publicdomain/zero/1.0/

---

## General

- The project license is MIT (see `LICENSE`).
- Per MIT and CC0, the original copyright and
  license notices are retained in vendored files and/or documented here.