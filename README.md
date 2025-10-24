# FileCryptor

Secure, verifiable, and portable encrypted archives.

FileCryptor consolidates one or more files or directories into a single encrypted container (.encf) suitable for storage, transfer, and subsequent verification. It employs robust password-based key derivation, authenticated chunked encryption, and an internal TAR-based archive, thereby providing confidentiality alongside strong per-file integrity assurances.

### Overview
- Chunked, authenticated encryption (per‑chunk Poly1305) with Argon2id‑derived keys.
- TAR (optionally GZIP) packaging with PAX metadata and per‑file SHA‑256.
- Split output (.partN), overwrite‑safe I/O, pass‑through for .tar/.tar.gz, and automatic zeroization of sensitive buffers.
- Verification runs automatically after encryption; the output is finalized only if verification succeeds. Use `--no-verify` to skip (not recommended).

### Cipher selection
- Default: [QZE512](https://github.com/erqr/qze512streamcipher) (512‑bit encryption key).
- Alternative: XChaCha20 (256‑bit encryption key). Enable with `--cipher xchacha20` for both “encrypt” and CLI “benchmark”.
- Domain separation and counters:
  - One‑time MAC key (OTK): derived from keystream at counter = 0 using a distinct label (OTK_LABEL).
  - Data keystream: uses a separate label (KS_LABEL) and starts at counter = 1.
- Encryption key length depends on the cipher: 64 bytes (QZE512) or 32 bytes (XChaCha20). The MAC key is always 32 bytes.

### How it protects your data
- The password is processed with Argon2id to derive two keys: an encryption key (64B for QZE512, 32B for XChaCha20) and a 256‑bit MAC key.
- For each chunk:
  - AAD = header (seq: u64le, ptLen: u32le, flags: u8; 13 bytes) || macKey' (32 bytes).
    - macKey' = HMAC‑SHA256(macKey, "ctx" || serializedHeader) where serializedHeader is the exact byte sequence of the public header (including CRC).
  - Ciphertext is produced by the StreamCipher domain‑separated with KS_LABEL and counter starting at 1.
  - Tag = Poly1305(OTK, pad16(AAD) || pad16(ciphertext) || le64(lenAAD) || le64(lenCiphertext)), with OTK derived via OTK_LABEL at counter 0.
  - Nonce per chunk = nonce base (16 bytes from preamble) || u64le(seq), total 24 bytes.
- The public container header (salt, nonce, KDF parameters, compression flag, chunk size) is protected with CRC32 for sanity; the payload is fully authenticated by Poly1305 per chunk.

---

## Table of contents

- [Key features](#key-features)
- [Requirements](#requirements)
- [Build and run](#build-and-run)
  * [Option A — Maven (recommended)](#option-a--maven-recommended)
  * [Option B — Plain javac](#option-b--plain-javac)
- [Size formats](#size-formats)
- [Overwrite policy (-y)](#overwrite-policy--y)
- [Splitting into parts (.partN)](#splitting-into-parts-partn)
- [TAR pass‑through mode](#tar-pass%E2%80%91through-mode)
- [Commands and options](#commands-and-options)
  * [1) encrypt](#1-encrypt)
  * [2) decrypt](#2-decrypt)
  * [3) list](#3-list)
  * [4) info](#4-info)
  * [5) verify](#5-verify)
  * [6) benchmark](#6-benchmark)
- [Keystream benchmark tool](#keystream-benchmark-tool)
  * [CLI “benchmark” vs micro “Benchmark.java”](#cli-benchmark-vs-micro-benchmarkjava)
- [How integrity is verified](#how-integrity-is-verified)
- [Secure password selection](#secure-password-selection)
  * [Quick recommendations](#quick-recommendations)
  * [How to create a strong password](#how-to-create-a-strong-password)
  * [What to avoid](#what-to-avoid)
  * [Typing and locale pitfalls](#typing-and-locale-pitfalls)
  * [Length and entropy (guidance)](#length-and-entropy-guidance)
  * [Threat model and KDF interplay](#threat-model-and-kdf-interplay)
  * [Storage and recovery](#storage-and-recovery)
  * [Operational best practices](#operational-best-practices)
  * [Rotation and compromise response](#rotation-and-compromise-response)
- [Container format (overview)](#container-format-overview)
- [Errors and troubleshooting](#errors-and-troubleshooting)
- [Security notes](#security-notes)
- [License](#license)
- [Acknowledgments](#acknowledgments)

---

## Key features

- Public container header (with CRC for integrity).
- Commands: encrypt / decrypt / list / info / verify / benchmark.
- TAR pipeline with PAX: path, mode, uid/gid, uname/gname, and per‑file SHA‑256.
- Pass‑through mode: if the input is a .tar/.tar.gz/.tgz, it’s encrypted as‑is (no re‑tarring).
- Optional compression (GZIP) in the TAR pipeline (ignored in pass‑through).
- Extraction safety: symbolic links (typeflag '2') and hard links (typeflag '1') are ignored during extraction to avoid unintended link creation.
- Optional multi‑part output (.partN files).
- Safe overwrite policy (ASK/ALWAYS/NEVER) via -y.
- info prints public payload structure and statistics; with -k it validates stream authentication.
- verify decrypts, reads the TAR, validates per‑file SHA‑256 from PAX, prints a summary, and reports when required metadata is missing.
- Benchmark mode (no on‑disk output) with adjustable Argon2 (-m, -i, -p).
- Adjustable chunk size (default: 1 MiB).
- Cipher selection: default is QZE512; XChaCha20 is available via `--cipher xchacha20`.

Notes
- Passwords are requested interactively (no echo when Console is available). In environments without Console, input is visible (with a warning).
- The header is public (salt, nonce, Argon2 parameters, compression flag, chunk size, cipherId, CRC32).
- The payload is a chunked stream: each chunk has a short header + data + Poly1305 tag.
- In TAR modes, internal paths are always relative (no leading slash).

---

## Requirements

- JDK 11+.
- Maven 3.6+ (recommended) to build and run the full JUnit/Hamcrest test suite via `mvn verify`.
- Operating systems: Linux, macOS, and Windows are supported.
  - POSIX ownership/permissions restoration is best‑effort and silently skipped on non‑POSIX filesystems (e.g., typical Windows volumes).
- Memory: Argon2 can be memory‑intensive. The default `-m` for encryption is 500 MiB. Reduce `-m` on constrained systems or increase the Java heap (`-Xmx`) if needed.
- Disk space: ensure enough free space for the output and temporary artifacts (the tool writes to temporary files/parts before finalizing).
- No external runtime dependencies beyond the JDK standard library; all cryptographic and TAR logic is included in the project.

---

## Build and run

You can build and run with Maven (recommended) or plain `javac`.

### Option A — Maven (recommended)

Build, run the full test suite, and produce artifacts:
```
mvn verify
```
- `verify` executes compilation, unit tests (JUnit/Hamcrest), packaging, and verification steps. This ensures you run with the validated build.

Run (from compiled classes):
```
# Unix/macOS
java -cp target/classes com.github.erqr.encryption512.FileCryptor help

# Windows (CMD)
java -cp target\classes com.github.erqr.encryption512.FileCryptor help
```

Notes:
- Prefer `mvn verify` over skipping tests; the test suite has broad coverage for error handling and test vectors.
- If you only want to execute tests:
  ```
  mvn test
  ```

### Option B — Plain javac

Build and run:

```
cd src/main/java
javac -d out com/github/erqr/encryption512/*.java
java -cp out com.github.erqr.encryption512.FileCryptor help
```

Important:
- The plain `javac` path does not run the test suite. For validated builds, prefer the Maven workflow (`mvn verify`).
- If you see `OutOfMemoryError` with large Argon2 settings, either lower `-m` (e.g., `-m 256M`) or increase the Java heap (e.g., `-Xmx2g`).
- On Windows, remember CLI quoting rules (prefer double quotes for paths). In PowerShell, single quotes work for literal strings.

---

## Size formats

CLI inputs:
- Suffixes: K = KiB, M = MiB, G = GiB (base 1024). Examples: 512M, 1G, 256K.
- If no suffix is provided, MiB is assumed for size‑like options (e.g., -m, -a).

Human‑readable outputs:
- Argon2 parameters and chunk sizes are printed using IEC units (KiB, MiB, GiB).
- Hashing and benchmark throughput are reported explicitly in MiB/s.

---

## Overwrite policy (-y)

- ALWAYS: write/replace the destination directly.
- ASK: if the destination exists, ask; on refusal, an alternative “name (n).ext” is chosen automatically.
- NEVER: if the destination exists, the tool deterministically picks an alternative “name (n).ext” before opening the file (creation uses CREATE_NEW to avoid races).

Tip: passing “-y” with no value implies ALWAYS.

---

## Splitting into parts (.partN)

- Use `-s <size>` to split the container into sequential parts: file.encf.part1, .part2, ...
- The first part contains the header. Keep all parts in the same directory for list/decrypt/info/verify.
- Part size must be larger than the header size.
- You may pass either the .encf file or any .encf.partN to list/decrypt/info/verify. The program automatically resolves the header from part1 and validates the presence and contiguity of all parts before streaming the payload.

---

## TAR pass‑through mode

- If you pass exactly one input and it’s a .tar, .tar.gz, or .tgz:
  - It’s encrypted as‑is (no new TAR is created).
  - The compression flag in the header reflects the input: .tar = not compressed; .tar.gz/.tgz = GZIP.
  - The `-c` flag is ignored in pass‑through mode (compression is already in the .tar.gz).

On decrypt:
- If the header indicates compression, the decrypted stream is GZIP‑inflated before feeding the TAR reader (normal extract mode).
- With `-t`, the decrypted payload is written verbatim as a .tar or .tar.gz file (no inflation).

Note:
- In `-t` mode, pass‑through containers produce a .tar (for uncompressed payloads) or a .tar.gz (for compressed payloads) exactly matching the original compression status recorded in the header.

---

## Commands and options

### 1) encrypt
Package (TAR) and encrypt files/directories.

Usage:
```
encrypt -o <output> -f <file1> [file2] ... \
  [-m <memory>] [-i <iterations>] [-p <parallelism>] \
  [-c <level>] [-s <size>] [-y [ask|always|never]] \
  [--chunk <size>] [--cipher <qze512|xchacha20>] [--no-verify]
```

Options:
- `-o`: Output base path (.encf is appended automatically).
- `-f`: List of files/folders to encrypt.
- `-m`: Argon2 memory in MiB (default: 500). Accepts K/M/G; no suffix => MiB.
- `-i`: Argon2 iterations (default: 10).
- `-p`: Argon2 parallelism (default: 4).
- `-c`  [level] Enable GZIP compression (0‑9). If level is omitted, defaults to 9. Ignored in pass‑through mode (.tar/.tar.gz/.tgz input).
- `-s`: Split the final file into parts of the given size (e.g., 1G, 700M).
- `-y`: Overwrite policy (ask|always|never). No value => ALWAYS.
- `--chunk`: Chunk size for the encrypted stream (default: 1M). Accepts K/M/G.
- `--cipher <qze512|xchacha20>`: Choose the stream cipher (default: qze512).
- `--no-verify`: Skip post‑encrypt verification (verification runs automatically by default and is recommended).

Behaviors:
- If the input is a single .tar/.tar.gz/.tgz, pass‑through mode is used (no new TAR). In pass‑through, the `-c` flag is ignored (compression is inferred from the input: .tar.gz/.tgz => compressed, .tar => not compressed).
- The selected chunk size is stored in the header and used automatically during decryption.
- Password is requested with confirmation.
- The tool performs post‑encrypt verification automatically and only finalizes the output if verification succeeds. Use `--no-verify` to skip.

Examples:
```
# Pack and encrypt two folders with compression, larger chunks, and stronger Argon2
encrypt -o backup -f docs photos -c --chunk 2M -m 1G -i 12 -p 4 -y ask

# Encrypt an existing tar.gz (pass‑through), larger chunks, and default verification
encrypt -o backup-mar -f package.tar.gz --chunk 4M -y always

# Use XChaCha20 instead of the default cipher
encrypt -o backup -f docs --cipher xchacha20 --chunk 2M -m 512M -i 6 -p 4

# Split output into ~700 MiB parts, never overwrite existing files, default chunks
encrypt -o vault -f movies -s 700M -y never

# Fast backup: lighter Argon2 for low-memory/slow-disk environments, default chunks
encrypt -o quick -f src -m 128M -i 3 -p 2
```

### 2) decrypt
Decrypt and extract. You can output a TAR/TAR.GZ (`-t`) or materialize files.

Usage:
```
decrypt -o <dest> -f <file.encf|.encf.partN> [-l <file1> ...] [-t] [-y [ask|always|never]]
```

Options:
- `-o`: Output path.
  - Default mode: a directory to extract files into.
  - With `-t`: either a file path (.tar/.tar.gz) or a directory.
    - If a directory (existing or ending with a path separator), the output file will be named `<dirName>.tar[.gz]` inside it.
    - If a file path without an extension, the tool appends `.tar` or `.tar.gz` based on the container’s compression flag.
- `-f`: .encf file (or any part: .encf.partN).
- `-l`: extract only specific files/folders (prefix match).
- `-t`: instead of extracting files, write a .tar (or .tar.gz) to the output path.
- `-y`: overwrite policy.

Examples:
```
# Extract everything (materialize files)
decrypt -o restore -f backup.encf

# Extract only "docs" and "photos/2024"
decrypt -o restore -f backup.encf -l docs photos/2024

# Save the decrypted TAR (or TAR.GZ) to a specific file
decrypt -o /tmp/out.tar.gz -f backup.encf -t

# Save the decrypted TAR (or TAR.GZ) into a directory (file will be named <dirName>.tar[.gz])
decrypt -o out/ -f backup.encf -t

# Save the decrypted TAR (or TAR.GZ) to a path without extension (the tool appends .tar or .tar.gz)
decrypt -o /tmp/out -f backup.encf -t
```

Notes:
- With `-t`, if `-o` points to an existing directory or ends with a path separator, the output file is named `<dirName>.tar[.gz]` inside that directory. Otherwise, `-o` is treated as the exact output file path.
- During normal extraction (without `-t`), symbolic links (typeflag '2') and hard links (typeflag '1') are ignored by design to avoid unintended link creation on the target filesystem. Regular files and directories are restored with normalized, relative paths only.

### 3) list
List the names of files/folders in the container (requires password).

Usage:
```
list <file.encf|.encf.partN>
```

- Reads and validates blocks while traversing the stream.
- Useful to inspect content without extracting.

### 4) info
Show public information; with `-k`, validate stream integrity (by blocks) using the password.

Usage:
```
info <file.encf|.encf.partN> [-k]
```

- Without `-k`: prints version, Argon2 params, compression, header CRC, base nonce, chunk stats, and overhead.
- With `-k`: derives keys and validates integrity of all blocks (does not verify per‑file TAR SHA‑256).

### 5) verify
Validate per‑file integrity using SHA‑256 from PAX inside the decrypted TAR.

Usage:
```
verify <file.encf|.encf.partN>
```

What it does:
- Prompts for the password.
- Decrypts the payload and reads the TAR (inflates if needed).
- For each regular file, fetches SHA‑256 from PAX and computes SHA‑256 of the decrypted content, comparing both.
- Prints a summary with:
  - total regular files seen,
  - how many were verified (had PAX SHA‑256),
  - number of errors, listing files with errors, classified as:
    - integrity error (hash mismatch),
    - read error (I/O issues).
- If no file has PAX SHA‑256, it reports that required metadata was not found and returns FAIL.

Tip: when you create the container with this program (non pass‑through), PAX SHA‑256 is embedded automatically. In pass‑through, ensure your input .tar/.tar.gz already contains PAX SHA‑256 if you want per‑file verify to work.  
Note:
- Containers created in pass‑through mode only have per‑file verification if the original TAR already contained PAX SHA‑256 for its entries. Otherwise, verify will report missing metadata and return FAIL even if decryption was correct.

### 6) benchmark
Run the pipeline without writing to disk (TAR+Encrypt over a real input or a synthetic byte stream).

Usage:
```
benchmark [-f <fileOrDir>] [-a <size>] [-m <memory>] [-i <iterations>] [-p <parallelism>] [-c <level>] [--chunk <size>] [--cipher <qze512|xchacha20>]
```

Options:
- `-f <fileOrDir>`: Use an existing file or directory as input. The tool creates a TAR (optionally GZIP) in-memory and encrypts it. No output file is created.
- `-a <size>`: Synthetic input size (default: 500M). Ignored if `-f` is used. Accepts K/M/G suffix (e.g., 512M, 2G).
- `-m <memory>`: Argon2 memory limit (size string, e.g., 256M, 1G). This value is used in the benchmark KDF.
- `-i <iterations>`: Argon2 iterations (integer).
- `-p <parallelism>`: Argon2 parallelism (lanes/threads, integer).
- `-c`  [level] Enable GZIP compression (0‑9). If level is omitted, uses 9.
- `--chunk <size>`: Chunk size for the encrypted stream (default: 1M). Accepts K/M/G suffix.
- `--cipher <qze512|xchacha20>`: Choose the stream cipher (default: qze512). The micro‑benchmark tool (“Benchmark.java”) exercises both ciphers by design.

Notes:
- When `-f` is provided, `-a` is ignored.
- With synthetic input (`-a`), the benchmark prints throughput (MiB/s). With real input (`-f`), it reports total time for the TAR+Encrypt pipeline.
- All parameters (`-m`, `-i`, `-p`, `--chunk`, `-c`) are honored exactly as passed; nothing is written to disk.

Examples:
```
# Synthetic, 2 GiB, no compression, default chunk (1M), default Argon2
benchmark -a 2G

# Synthetic, 1 GiB, smaller chunks (512 KiB), lighter Argon2
benchmark -a 1G --chunk 512K -m 64M -i 3 -p 2

# Real directory with compression and moderate Argon2
benchmark -f ./data -c -m 256M -i 3 -p 2

# Real file, larger chunks (8 MiB) and heavier Argon2
benchmark -f backup.tar --chunk 8M -m 1G -i 5 -p 4

# Real directory, explicitly set chunk size
benchmark -f /var/log --chunk 2M
```

---

## Keystream benchmark tool

- Purpose: single‑threaded microbenchmark of the keystream block method.
- Defaults: warmup 5000 ms, measure 10000 ms, GC forced before measuring if `--gc=true`.
- Reports: checksum, throughput in MB/s and MiB/s, average ns/byte, average ns per 128‑byte block, cycles/byte (requires CPU frequency), and latency per block (min/median/p90/p99).
- Usage:
```
# Basic run (CPU @ 3.5 GHz, force GC)
Benchmark --cpu=3.5GHz --gc=true

# Custom timings and batch size
Benchmark --cpu=4200MHz --warmup-ms=5000 --measure-ms=10000 --batch=256 --lat-samples=32768
```
- Important flags:
  - `--cpu=` value in GHz/MHz/kHz/Hz (e.g., 3.6GHz, 3600MHz, 3600000000). Used to compute cycles/byte.
  - `--warmup-ms=` warmup duration (default 5000).
  - `--measure-ms=` measurement duration (default 10000).
  - `--gc=` true|false to force GC before measuring (default true).
  - `--batch=` number of blocks per inner loop (default 256).
  - `--lat-samples=` number of latency samples to retain (default 32768).
  - `--seed=` RNG seed for deterministic inputs (default 0xC0FFEE).

Tips for stable results:
- Close background apps and set a fixed/performance CPU governor (disable turbo/boost if you need strict repeatability).
- Pin to a single core and keep the machine thermally stable.
- Optionally run with a fixed heap to reduce GC noise, e.g., `-Xms1g -Xmx1g`.

### CLI “benchmark” vs micro “Benchmark.java”

- CLI benchmark: measures the full pipeline (TAR + optional GZIP + chunked encryption + MAC‑bound header) with no disk output.
- The micro‑benchmark runs both ciphers (QZE512 and XChaCha20) in sequence.
- The micro‑benchmark exclusively measures the keystream function.

See [benchmark](benchmark/benchmark.txt) run on a Ryzen 7 5700U with 16GB of RAM.

---

## How integrity is verified

- By blocks (`info -k`, `list`, `decrypt`): uses the authenticated stream cipher; detects corruption in the encrypted payload.
- `list` aborts at the first authentication failure and surfaces the error (no attempt is made to continue scanning).
- Per file (`verify` and during `encrypt`’s default post‑verification): relies on each TAR entry carrying SHA‑256 via PAX.
  - Without PAX SHA‑256, you cannot attest per‑file integrity with plain TAR; the program reports missing metadata and returns FAIL.

---

## Secure password selection

Purpose: guidance for creating and handling strong passwords (or passphrases) for FileCryptor, minimizing risk from offline attacks even with strong KDFs (Argon2id).

### Quick recommendations
- Use a unique passphrase per container (no reuse).
- Prefer one of:
  - 7+ random words (Diceware), separated by single spaces.
  - 20+ truly random characters (generated by a password manager).
- Store the password in a reputable manager and keep a secure offline backup.
- Verify early that you can unlock the container:
  - On creation: encryption auto‑verifies by default; or run `info -k` or `verify` immediately after.

### How to create a strong password
Option A — Password manager (recommended)
- Generate 20+ random characters (A–Z, a–z, 0–9, symbols).
- Save it in your vault; add a clear label (e.g., “FileCryptor – Project X – 2025”).
- Prefer managers that support auto‑clearing clipboard and secure desktop/keyboard input, when available.

Option B — Passphrase from random words (Diceware)
- Roll five physical dice per word using a Diceware list; repeat for 7 words (6 is a practical floor; 7 provides a more comfortable margin).
- Use single spaces between words; avoid introducing predictable patterns.
- Illustrative example (do not use): “courtyard brave torque moss eclipse lighthouse”.

### What to avoid
- Reusing the same password elsewhere.
- Song lyrics, quotes, dates, names, license plates, IDs, addresses.
- Obvious substitutions (password → p@ssw0rd), repetitions (“aaaaaa”), sequences (“123456”, “qwerty”).
- Fixed “rules” (first letter uppercase + a number + a symbol at the end).

### Typing and locale pitfalls
- Keyboard layouts and Unicode normalization can change what is actually entered. To avoid surprises:
  - Prefer a consistent input method on the same machine/locale.
  - If using non‑ASCII characters, ensure you can reproduce them reliably across environments.
  - For frequently typed passwords, consider limiting to printable ASCII to avoid layout/IME ambiguity.
- Always perform an unlock test (`info -k` or `verify`) on the target environment before deleting original data.

### Length and entropy (guidance)
- Diceware (~12.9 bits/word): 6 words ≈ 77 bits; 7 words ≈ 90 bits. Prefer 7 when practical.
- 16 random characters from a 94‑character set ≈ 105 bits; 20+ provides a stronger margin.
- Higher entropy makes offline attacks significantly more expensive, even with specialized hardware.

### Threat model and KDF interplay
- FileCryptor uses Argon2id with configurable memory/iterations/parallelism. It slows down offline guessing but cannot enforce rate limits.
- Strong passphrases remain essential. Aim for ≥ ~80 bits of entropy (e.g., 7 Diceware words) or 20+ random characters.
- Practical Argon2 guidance:
  - Memory: hundreds of MiB (e.g., 256–1024 MiB) on desktops; reduce only for constrained devices.
  - Iterations: 3–10+ based on acceptable latency.
  - Parallelism: match CPU cores where feasible.
- These values influence decryption latency for you and attackers alike; choose within your operational budget.

### Storage and recovery
- Use a password manager with secure synchronization and MFA.
- Keep an offline backup: printed and sealed, or on separate encrypted media.
- Periodically test your recovery path by performing a non‑destructive unlock (`info -k`) using the stored password to ensure the backup remains usable.
- Avoid photographing the password or keeping notes in predictable locations.

### Operational best practices
- Verify immediately after creation:
  - Encryption auto‑verifies by default; alternatively run `verify` / `info -k` right after, to ensure the password was captured correctly.
- Keep Argon2id parameters high within your device limits (memory/iterations/parallelism). Strong KDF settings do not compensate for weak passwords but raise the attack cost.
- Avoid typing passwords on untrusted systems. Prefer a real console with input echo disabled when available.
- Clipboard hygiene: if you copy from a manager, prefer auto‑clearing clipboards and lock the screen promptly.

### Rotation and compromise response
- Changing a container password requires re‑encryption:
  1) Decrypt (either extract files or save the TAR/TAR.GZ with `-t`).
  2) Re‑encrypt with `encrypt` using the new password and desired Argon2 parameters.
- If compromise is suspected:
  - Re‑encrypt immediately with a new, strong passphrase.
  - Invalidate and securely destroy any exposed backups containing the old password.

Note: the examples above are purely illustrative; do not use them verbatim.

---

## Container format (overview)

- Public header (serialized with DataOutputStream; versioned; big‑endian ints/longs)
  - Layout (in this exact order):
    1) MAGIC: 4 bytes "ENCF"
    2) version: UTF string (DataOutputStream.writeUTF)
    3) saltLen: int
    4) salt: saltLen bytes (typically 128)
    5) nonceLen: int
    6) nonce (public/base nonce): nonceLen bytes (typically 16)
    7) memory: int (Argon2 memory in KiB)
    8) iterations: int (Argon2 iterations)
    9) parallelism: int (Argon2 lanes)
    10) chunkSize: int (bytes; max plaintext per chunk)
    11) cipherId: int (0 = QZE512, 1 = XChaCha20)
    12) compressed: boolean (true => payload is GZIP(TAR), false => TAR)
    13) headerCRC: long (8 bytes)
  - CRC details:
    - headerCRC is CRC32 computed over fields 1..12 exactly as serialized (it does not include the CRC itself) and stored as an 8‑byte long (big‑endian).
  - Units:
    - memory is in KiB; chunkSize is in bytes.

- Payload (cipher layer: preamble + authenticated chunks)
  - Preamble (public): 4 bytes "CSCH" + 16 bytes nonce base.
    - On decrypt, the 16‑byte nonce base from the preamble must equal the public nonce from the header; mismatch aborts the stream early.
  - Per‑chunk record (repeats until last=1):
    - header (13 bytes, public) = u64le(seq) | u32le(ptLen) | u8 flags
      - seq starts at 0 and increments by 1
      - flags: bit0 = last
      - Constraint: 0 ≤ ptLen ≤ chunkSize (from header)
    - ciphertext: ptLen bytes
    - tag: 16 bytes (Poly1305)
  - Nonce per chunk:
    - nonce = nonce base (16 bytes) || u64le(seq)  // 16 + 8 = 24 bytes

- Tag computation (Poly1305 with domain‑separated OTK)
- OTK derivation:
  - Reserve counter = 0 exclusively for OTK with a distinct label (OTK_LABEL).
  - Generate one keystream block using `generateKeystreamBlock(OTK_LABEL, nonce, counter=0)` and take `OTK = KS[0..31]`.
  - Data encryption uses `KS_LABEL` and starts at `counter = 1` (domain separation from OTK).
- Additional authenticated data (AAD) per chunk:
  - `AAD = header(13 bytes) || macKey' (32 bytes)`, total lenAAD = 45
- Tag:
  - `tag = Poly1305(OTK, pad16(AAD) || pad16(ciphertext) || le64(lenAAD=45) || le64(lenCiphertext=ptLen))`

- End‑of‑stream
  - The stream ends immediately after the tag of the chunk where `flags.last = 1` (the last chunk may have `ptLen = 0`).

- Nonce/preamble unification and context binding
  - The 16‑byte base nonce in the cipher preamble must be identical to the public nonce in the header; on decrypt, a mismatch aborts with a clear error.
- Context binding of the MAC key:
  - `macKey' = HMAC‑SHA256(macKey, "ctx" || serializedHeader)`
  - serializedHeader is the exact byte sequence of the entire serialized public header as written to disk (including the CRC field).
  - macKey' is not transmitted; it is appended to each chunk’s AAD (header || macKey'). Any header tampering changes macKey' and invalidates all chunk tags. The stream cipher itself uses encKey for keystream generation; macKey' is only used for MAC AAD binding.

---

## Errors and troubleshooting

Header/opening issues
- "Invalid file (wrong MAGIC)" or "Invalid header CRC (expected=..., found=...)"
  - Meaning: Not a valid container, incompatible/corrupted header, or wrong version.
  - Fix: Ensure you’re opening a .encf or .encf.part1 created by this tool. Recopy the file. If split, make sure all parts are present.
- "Invalid salt length in header: ..." / "Invalid nonce length in header: ..."
  - Meaning: Header is damaged or incompatible.
  - Fix: Re‑transfer the file, verify you’re not mixing parts from different containers.
- "Input file not found: ..."
  - Fix: Check the path or current directory.

Multipart (.partN) issues
- "Missing first part: ...", "No parts found for base name: ...", or "Missing parts for base 'X': [..]"
  - Meaning: Not all parts are in the same directory or file names changed.
  - Fix: Place all .partN files together, with 1‑based contiguous numbering, and keep original names.
- "Part size (-s) must be larger than the header size (... bytes)."
  - Meaning: Requested split size is too small to contain the header in part1.
  - Fix: Choose a larger `-s` (e.g., `-s 10M`).
- "EOF while skipping header region in part N"
  - Meaning: Part N is truncated or in the wrong order/base.
  - Fix: Recopy that part and verify numbering and base name.

Decryption/authentication issues
- "Integrity verified: FAIL" (`info -k`) or "Invalid MAC (seq=N)" during decrypt/list
  - Meaning: Wrong password or the payload is corrupted/tampered.
  - Fix: Re‑enter the correct password; re‑transfer the file; ensure all parts are intact.
- "Nonce base mismatch between header and preamble"
  - Meaning: Payload doesn’t match the public header (corruption/tampering).
  - Fix: Re‑transfer the file; don’t mix parts from different containers.
- "Invalid sequence: expected N, got M" or "File ends exactly after the last tag: FAIL" (seen in `info`)
  - Meaning: Structural inconsistency in the chunk stream (gaps, truncated end).
  - Fix: Recopy the file/parts; verify the storage media.
- "Unsupported flags 0x.. at seq=N"
  - Meaning: The chunk carries unknown flags (likely corruption or a version mismatch).
  - Fix: Re‑transfer the file or re‑create the container with the current tool.
- "Invalid zero-length non-last chunk"
  - Meaning: Structural error in the stream (a zero‑length chunk marked as non‑final).
  - Fix: Re‑transfer the file; this indicates corruption.
- "Chunk size N exceeds maxChunkSize M"
  - Meaning: The stream announced a chunk bigger than the expected maximum (policy).
  - Fix: Re‑transfer the file or adjust the expected max if you set one incorrectly.

TAR/content verification issues
- Verify: "Required PAX SHA256 metadata was not found in the TAR."
  - Meaning: The TAR does not carry per‑file SHA‑256 in PAX headers.
  - Fix: Recreate the container without pass‑through so the tool emits PAX SHA‑256, or provide a TAR that already includes PAX SHA‑256.
- Verify: "<path>: integrity error (hash mismatch)"
  - Meaning: Decrypted file content does not match the PAX SHA‑256 recorded for that entry.
  - Fix: Recreate the TAR/container from known‑good sources; check for corruption.
- Verify: "<path>: read error (...)"
  - Meaning: TAR stream ended prematurely or was corrupted after decryption.
  - Fix: Re‑transfer the container; verify parts.

Compression/payload mismatches
- "java.util.zip.ZipException: Not in GZIP format" (when compressed=true in header)
  - Meaning: The payload isn’t a valid GZIP stream (corruption or mismatched header).
  - Fix: Re‑transfer; ensure you didn’t mix pass‑through and non pass‑through assets.

Filesystem/overwrite issues
- "Split aborted: target parts already exist and overwrite is disabled (NEVER)." or overwrite prompts
  - Fix: Use `-y always` to overwrite, `-y never` to forbid, or `-y ask` for prompts. Remove or rename existing files before retrying.
- "Could not create destination directory/parent directory" or "Permission denied"
  - Fix: Check write permissions and free space; run in a writable location; create parents manually if needed.

Performance and Argon2 tuning
- Argon2 is slow/heavy
  - Fix: Lower `-m` (e.g., 256M), reduce `-i` (e.g., 3), and tune `-p` to your CPU cores.
- Out‑of‑memory during KDF
  - Fix: Reduce `-m`; close other memory‑heavy applications.

CLI/UX tips
- `info`: shows public, passwordless metadata (header, KDF params, payload layout). `info -k` prompts for your password and performs an end‑to‑end integrity check (block authentication) without extracting.
- `list`: requires your password; decrypts and scans the TAR stream chunk by chunk, printing each path. Useful to validate streaming and catch MAC errors early.
- Password prompt: when no Console is available, input will echo to the screen; a warning is shown. Prefer a real terminal to avoid echoing.
- Windows quoting: wrap paths in double quotes and avoid unescaped special characters such as ^, |, &, <, >, and %. In PowerShell, single quotes also work for literal strings.
- `verify`: run `verify <file>` to check each file’s SHA‑256 (from PAX) against decrypted content.
- Compression: to gzip the TAR before encryption, use `-c` or `-c <level>`. `-c` alone defaults to level 9; omit `-c` to disable compression.

---

## Security notes

This section summarizes the security properties, assumptions, and practical considerations of the current container format (v1.0) and implementation.

- Threat model and goals
  - Confidentiality and integrity of the payload (TAR or TAR.GZ) against offline adversaries who can read and modify the container.
  - Resistance to random corruption via header CRC and strong cryptographic integrity on payload via Poly1305 per chunk.
  - Not designed for forward secrecy or multi‑party protocols; this is a file‑at‑rest format.

- Cryptographic construction (high level)
  - KDF: `Argon2id(password, salt, memory, iterations, parallelism) → encKey || macKey`.
    - The encryption key length depends on the selected cipher (64 bytes for QZE512, 32 bytes for XChaCha20).
    - macKey is 32 bytes (256 bits) and is used only to derive macKey’.
    - Header binding: `macKey’ = HMAC‑SHA256(macKey, "ctx" || serialized header)`.
    - serializedHeader is the exact byte sequence of the entire serialized public header as written to disk (including the CRC field).
    - Binds MAC/keystream context to the public header. Any header tampering yields MAC failure later.
  - Stream layer per chunk:
    - Nonce per chunk: `nonce = nonce base (16 bytes) || u64le(seq)`.
    - Domain separation: OTK_LABEL for Poly1305 one‑time key (counter 0), KS_LABEL for data keystream (counter starts at 1).
    - Poly1305 tag (using a per‑chunk OTK) over `pad16(AAD) || pad16(ciphertext) || le64(lenAAD=45) || le64(lenCiphertext=ptLen)`, per RFC 8439.
    - Each chunk is independently authenticated; chunks cannot be spliced, reordered, or altered without detection.

- Header integrity, CRC, and tamper response
  - The header includes a CRC32 for accidental corruption detection. It is not a cryptographic authenticator.
  - The real authenticity linkage is via macKey’: if an attacker edits any header field, macKey’ changes and all subsequent MAC checks fail.
  - Important: the decryptor must first derive keys using header parameters; a maliciously crafted header can cause denial‑of‑service by demanding excessive Argon2 memory or time. Consider limiting acceptable Argon2 parameters before attempting derivation (e.g., hard caps and/or a “safe mode”).

- Nonce management and domain separation
  - A 16‑byte random nonce base is generated per container and placed in the preamble; per‑chunk nonces append the 64‑bit sequence number.
  - OTK derivation uses a different label and counter from the data keystream. This prevents one‑time key reuse and cross‑protocol/keystream collisions.
  - Counter 0 is reserved for OTK; data starts at counter 1 to avoid overlaps.

- Integrity, malleability, and ordering
  - The Poly1305 tag authenticates both the chunk header and the ciphertext: `AAD = header(seq, ptLen, flags) || macKey'`, and the OTK is derived per chunk from `nonce base || seq`. This prevents:
    - Any modification of seq, ptLen, or flags.
    - Any modification of the ciphertext.
    - Cross‑file cut‑and‑paste: tags will not verify under a different file header because macKey' is bound to the serialized header.
  - Reordering or duplicating chunks within the same file is rejected by the decryptor’s strict sequence enforcement (expected seq). Note: the tag alone does not prevent moving an intact chunk to a different position; the sequence check is required and is performed before decryption.

- Truncation handling:
  - Tampering with the “last” flag is detected because it is authenticated.
  - Premature EOF (missing chunks before the last one) is detected when the decryptor cannot read the next authenticated record.

- Replay and cross‑container mixing
  - Each container uses a fresh salt and a fresh nonce base, producing independent keys/nonces even with the same password.
  - Copying chunks between containers fails: different keys and/or nonces imply MAC failure.

- Metadata exposure and side channels
  - Publicly visible: header fields (KDF parameters, compression flag, chunkSize), preamble nonce base, and each chunk’s plaintext length (ptLen).
    - This leaks the total payload size and chunk boundaries. If compression is enabled, it reveals compressed (not original) sizes.
    - File names, paths, and contents inside the TAR remain confidential without the password.
  - Error distinctions: the decryptor may throw different exceptions for structural vs MAC errors. This is acceptable for an offline file format but should be considered if integrating into interactive oracles.

- Password handling
  - Uses Argon2id with a 128‑byte random salt and configurable parameters. Weak passwords remain a primary risk.
  - Console.readPassword is used when available; otherwise input is echoed.
  - For long‑term protection, increase Argon2 memory/time within your operational constraints.

- Secret material lifetime
  - Sensitive keys are zeroed/destroyed when possible (including wiping intermediate buffers).

- Multi‑part containers
  - Part 1 contains the header and the start of the encrypted payload. Parts 2..N contain contiguous payload bytes.
  - Missing or reordered parts are detected via sequence enforcement and MAC verification.

- TAR extraction safety
  - Paths are normalized to avoid absolute paths and directory traversal. Overwrite behavior is governed by policy (ASK/ALWAYS/NEVER).
  - Timestamps and directory entries are restored carefully; however, treat extracted data as untrusted until verified.
  - For safety, the extractor ignores symbolic links (typeflag '2') and hard links (typeflag '1'). This avoids creating links on the target filesystem inadvertently.

- Argon2 parameter safety
  - The decrypt path currently trusts the header’s Argon2 settings. Malicious files can induce DoS by requiring extreme memory/time.
  - Recommended practice if you process untrusted containers:
    - Impose upper and lower bounds for memory, iterations, and parallelism (fail fast if out of policy).
    - Consider a “prompt‑to‑continue” or an offline verification step before derivation.
  - Defaults target interactive use on modern desktops; adjust for servers or constrained devices.
  - If you automate decryption for untrusted inputs, consider enforcing a local policy before KDF:
    - Reject memory outside [8 MiB, 2 GiB], iterations outside [1, 20], and parallelism outside [1, 32].
    - Fail fast with a clear error before attempting Argon2. This prevents excessive resource usage from malicious headers.

Example policy snippet (for illustration only):
```
	// Add to your codebase (e.g., FileCryptor) as a utility
	private static void enforceKdfPolicyOrThrow(int memoryKiB, int iterations, int parallelism) throws IOException {
		// Policy bounds for untrusted containers (adjust as needed)
		final int MIN_MEM_KiB = 8 * 1024;            // 8 MiB
		final int MAX_MEM_KiB = 2 * 1024 * 1024;     // 2 GiB
		final int MIN_IT      = 1,  MAX_IT      = 20;
		final int MIN_P       = 1,  MAX_P       = 32;

		if (memoryKiB < MIN_MEM_KiB || memoryKiB > MAX_MEM_KiB
			|| iterations < MIN_IT || iterations > MAX_IT
			|| parallelism < MIN_P || parallelism > MAX_P) {
			throw new IOException("Header Argon2 parameters out of policy bounds");
		}
	}
```

- Chunk size guidance (performance and observability)

  The chunk size is recorded in the public header and caps the plaintext processed per chunk. It’s primarily a performance tuning parameter.

  - Trade‑offs
    - Larger chunks: fewer chunk headers/MACs and slightly better throughput, at the cost of higher peak memory (roughly up to the chunk size) and bigger buffers.
    - Smaller chunks: lower peak memory and steadier progress on constrained systems, with a small throughput penalty due to more per‑chunk work.
  - Observability
    - As with any chunked, length‑preserving design, an observer can infer the total size and see that the final chunk is shorter. This is expected and not content‑revealing.
    - The chosen chunk size being public does not expose sensitive information; it’s an implementation detail.
    - Timing differences from different chunk sizes are local and, in typical offline use, not a practical concern.
  - Recommended settings
    - The default (e.g., 1 MiB) is a balanced choice for most environments.
    - Increase to 2–4 MiB if you want a small throughput boost on large, sequential I/O and have memory headroom.
    - Decrease to 256 KiB–1 MiB on low‑memory systems or when running many operations in parallel.
  - Notes
    - Per‑chunk overhead is small (about 29 bytes per chunk), so the performance difference between reasonable chunk sizes is modest. Choose based on memory/throughput needs rather than privacy.

- Compression guidance
  - Compression is applied before encryption. This is a standard, appropriate choice for offline archives and does not introduce practical risk in typical use.
  - “Decompression bomb” scenarios primarily matter when processing intentionally malicious, untrusted inputs. For routine workloads (your own files or trusted sources), this is not an operational concern. If you do handle untrusted data, consider reasonable output‑size or disk‑space limits.
  - Enable compression when it delivers clear savings (text, logs, source code). For already‑compressed content (photos, videos, archives), it rarely helps and can slightly increase size, so leaving it off is sensible.
  - Information exposure is largely unchanged: the container still reveals overall size. Compression may shift that size slightly but does not materially increase information disclosure in this design.
  - In short: enable compression for text‑heavy data where it measurably reduces size; otherwise, it is perfectly fine to keep it disabled.

- Configuration guidance (practical defaults)
  - Argon2id:
    - Memory: start at ~512 MiB for desktops; adjust down for constrained systems; never accept unbounded header values.
    - Iterations: 3–10+ depending on latency budget.
    - Parallelism: match CPU cores where feasible.
  - Chunk size: default 1 MiB; consider 1–8 MiB for typical disks; larger for high‑throughput environments.

---

## License

MIT — see [LICENSE](./LICENSE).

Third‑party notices: see [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md).

---

## Acknowledgments

- Bouncy Castle (Java) — Bouncy Castle Java Distribution (Mirror), MIT.
  https://github.com/bcgit/bc-java/tree/main
- alphazero/Blake2b — Java implementation of the BLAKE2b hash, CC0‑1.0.
  https://github.com/alphazero/Blake2b