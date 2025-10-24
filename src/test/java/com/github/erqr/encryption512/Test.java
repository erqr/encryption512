package com.github.erqr.encryption512;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.github.erqr.encryption512.tar.TarEntry;
import com.github.erqr.encryption512.tar.TarInputStream;
import com.github.erqr.encryption512.tar.TarOutputStream;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Random;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Unified JUnit 5 test suite (Hamcrest-based) that validates:
 *  - QZE512 keystream vectors (64-byte key)
 *  - XChaCha20 keystream vectors (32-byte key; 24-byte nonce)
 *  - Poly1305 MAC vectors
 *  - Argon2id v1.3 KDF vectors
 *  - Chunked stream cipher (ChunkedPoly1305Cipher) end-to-end behavior:
 *    correctness, framing, MAC validation, truncation, bounds, and error scenarios.
 *
 * Stream cipher vector TSVs:
 *  - Columns (format):
 *      name, rounds, key_hex, label_hex, nonce_hex, counter_hex, keystream_hex
 *  - Strict lengths per cipher:
 *      QZE512: key = 64 bytes, label = 8 bytes, nonce = 24 bytes
 *      XChaCha20:    key = 32 bytes, label = 8 bytes, nonce = 24 bytes
 *
 * All TSV files are under src/test/resources/vectors/.
 *
 * Supported byte spec formats in TSV (for all byte-array fields):
 *   - hex:...      -> literal hexadecimal
 *   - txt:...      -> UTF-8 text; supports escapes \n, \r, \t, \\ and \xHH (hex byte)
 *   - b64:...      -> Base64
 *   - zero:N       -> N zero bytes
 *   - inc:LEN[:S]  -> incremental bytes of length LEN starting at S (default S=0).
 *                     S accepts decimal or hex (e.g., 160 or 0xA0). Each byte = (S+i) mod 256.
 *   - repbyte:HH:N -> repeat single byte HH, N times
 *   - repseq:HEX:T -> repeat the HEX sequence until reaching T bytes (truncate if needed)
 *   - rnd:N:SEED   -> N bytes from new java.util.Random(SEED)
 *
 * Notes:
 *  - If keystream_hex is missing or empty for a row, the test can skip the comparison
 */
public class Test {

	// ---------------------------------------------------------------------
	// Stream cipher vectors (keystream)
	// ---------------------------------------------------------------------

	static class StreamCase {
		final String name;
		final byte[] key;      // 64 bytes for QZE512; 32 for XChaCha20
		final byte[] label;    // 8 bytes
		final byte[] nonce;    // 24 bytes
		final long counter;
		final byte[] expected; // 128 bytes of keystream (hex in TSV), may be null to skip compare
		final int rounds;

		StreamCase(String name, byte[] key, byte[] label, byte[] nonce,
				   long counter, byte[] expected, int rounds) {
			this.name = name;
			this.key = key;
			this.label = label;
			this.nonce = nonce;
			this.counter = counter;
			this.expected = expected;
			this.rounds = rounds;
		}

		@Override
		public String toString() {
			return name + " (rounds=" + rounds + ")";
		}
	}

	static Stream<StreamCase> streamVectors() {
		return readTsv("/vectors/streamcipher-vectors.tsv")
			.map(cols -> {
			if (cols.length < 6) {
				throw new IllegalArgumentException("Invalid stream TSV (need at least 6 columns): " + String.join(" | ", cols));
			}
			String name = cols[0];
			int rounds = Integer.parseInt(cols[1]);
			byte[] key = parseSpec(cols[2]);
			byte[] label = parseSpec(cols[3]);
			byte[] nonce = parseSpec(cols[4]);
			long counter = Long.parseUnsignedLong(cols[5].trim(), 16);

			byte[] ks = null;
			if (cols.length >= 7) {
				String ksHex = cols[6];
				if (ksHex != null && !ksHex.trim().isEmpty()) {
					ks = hexToBytes(ksHex);
				}
			}

			if (key.length != 64) throw new IllegalArgumentException("Key must be 64 bytes for " + name);
			if (label.length != 8) throw new IllegalArgumentException("label must be 8 bytes for " + name);
			if (nonce.length != 24) throw new IllegalArgumentException("nonce must be 24 bytes for " + name);
			if (ks != null && ks.length != 128) throw new IllegalArgumentException("Keystream must be 128 bytes for " + name);

			return new StreamCase(name, key, label, nonce, counter, ks, rounds);
		});
	}

	@ParameterizedTest(name = "{index}: {0}")
	@MethodSource("streamVectors")
	@DisplayName("Stream cipher: keystream block must match expected (128-byte blocks)")
	void keystream_vectors(StreamCase tv) {
		assumeTrue(tv.rounds == 6, "skip non-6-round vectors");
		assumeTrue(tv.expected != null, "skip missing expected keystream");

		StreamCipher cipher = new QZE512(tv.key);
		try {
			byte[] ks = new byte[128];
			cipher.generateKeystreamBlock(tv.label, tv.nonce, tv.counter, ks, 0, new long[16]);
			assertThat("Keystream mismatch for " + tv.name,
					   bytesToHex(ks), is(bytesToHex(tv.expected)));
		} finally {
			cipher.destroy();
		}
	}

	// XChaCha20 vectors (keystream)
	static Stream<StreamCase> xchachaVectors() {
		return readTsv("/vectors/xchacha20-vectors.tsv")
			.map(cols -> {
			if (cols.length < 6) {
				throw new IllegalArgumentException("Invalid XChaCha20 TSV (need at least 6 columns): " + String.join(" | ", cols));
			}
			String name = cols[0];
			int rounds = Integer.parseInt(cols[1]);
			byte[] key = parseSpec(cols[2]);
			byte[] label = parseSpec(cols[3]);
			byte[] nonce = parseSpec(cols[4]);
			long counter = Long.parseUnsignedLong(cols[5].trim(), 16);

			byte[] ks = null;
			if (cols.length >= 7) {
				String ksHex = cols[6];
				if (ksHex != null && !ksHex.trim().isEmpty()) {
					ks = hexToBytes(ksHex);
				}
			}

			if (key.length != 32) {
				throw new IllegalArgumentException("XChaCha20 key must be 32 bytes for " + name);
			}
			if (label.length != 8) throw new IllegalArgumentException("label must be 8 bytes for " + name);
			if (nonce.length != 24) throw new IllegalArgumentException("nonce must be 24 bytes for " + name);
			if (ks != null && ks.length != 128) throw new IllegalArgumentException("Keystream must be 128 bytes for " + name);

			return new StreamCase(name, key, label, nonce, counter, ks, rounds);
		});
	}

	@ParameterizedTest(name = "{index}: {0} (XChaCha20)")
	@MethodSource("xchachaVectors")
	@DisplayName("XChaCha20: keystream block must match expected (128-byte blocks)")
	void xchacha20_keystream_vectors(StreamCase tv) {
		assumeTrue(tv.rounds == 20, "skip non-20-round vectors");
		assumeTrue(tv.expected != null, "skip missing expected keystream");

		XChaCha20 cipher = new XChaCha20(tv.key);
		try {
			byte[] ks = new byte[128];
			cipher.generateKeystreamBlock(tv.label, tv.nonce, tv.counter, ks, 0, new long[16]);
			assertThat("Keystream mismatch for " + tv.name,
			           bytesToHex(ks), is(bytesToHex(tv.expected)));
		} finally {
			cipher.destroy();
		}
	}

	// ---------------------------------------------------------------------
	// Poly1305 vectors
	// ---------------------------------------------------------------------

	static class PolyCase {
		final String name;
		final byte[] key; // 32 bytes
		final byte[] msg;
		final String expectedHexLower;

		PolyCase(String name, byte[] key, byte[] msg, String expectedHex) {
			this.name = name;
			this.key = key;
			this.msg = msg;
			this.expectedHexLower = toLowerHex(expectedHex);
		}

		@Override
		public String toString() { return name; }
	}

	static Stream<PolyCase> poly1305Vectors() {
		// name  keyHex  msgSpec  tagHex
		return readTsv("/vectors/poly1305-vectors.tsv").map(cols -> {
			if (cols.length < 4) {
				throw new IllegalArgumentException("Invalid Poly1305 TSV (need 4 columns): " + String.join(" | ", cols));
			}
			String name = cols[0];
			byte[] key = hexToBytes(cols[1]);
			byte[] msg = parseSpec(cols[2]);
			String tagHex = cols[3];
			if (key.length != 32) {
				throw new IllegalArgumentException("Poly1305 key must be 32 bytes for " + name);
			}
			return new PolyCase(name, key, msg, tagHex);
		});
	}

	@ParameterizedTest(name = "{index}: {0}")
	@MethodSource("poly1305Vectors")
	@DisplayName("Poly1305: tag must match expected")
	void poly1305_vectors(PolyCase c) {
		Poly1305 p = new Poly1305();
		p.init(c.key);
		p.update(c.msg, 0, c.msg.length);
		byte[] tag = p.doFinal();

		assertThat("Poly1305 tag mismatch for " + c.name,
				   toLowerHex(bytesToHex(tag)), is(c.expectedHexLower));
	}

	// ---------------------------------------------------------------------
	// Argon2id v1.3 vectors
	// ---------------------------------------------------------------------

	static class Argon2Case {
		final String name;
		final byte[] password;
		final byte[] salt;
		final int parallelism;
		final int memoryKB;
		final int iterations;
		final int outLen;
		final String expectedLower;

		Argon2Case(String name, byte[] password, byte[] salt,
				   int parallelism, int memoryKB, int iterations, int outLen,
				   String expectedHex) {
			this.name = name;
			this.password = password;
			this.salt = salt;
			this.parallelism = parallelism;
			this.memoryKB = memoryKB;
			this.iterations = iterations;
			this.outLen = outLen;
			this.expectedLower = toLowerHex(expectedHex);
		}

		@Override
		public String toString() {
			return name + " [p=" + parallelism + ", mKB=" + memoryKB +
				", it=" + iterations + ", out=" + outLen + "]";
		}
	}

	static Stream<Argon2Case> argon2idVectors() {
		// name  passwordSpec  saltSpec  parallelism  memoryKB  iterations  outLen  expectedHex
		return readTsv("/vectors/argon2id-v1.3-vectors.tsv").map(cols -> {
			if (cols.length < 8) {
				throw new IllegalArgumentException("Invalid Argon2id TSV (need 8 columns): " + String.join(" | ", cols));
			}
			String name = cols[0];
			byte[] pwd = parseSpec(cols[1]); // may be empty
			byte[] salt = parseSpec(cols[2]); // may be empty
			int p = Integer.parseInt(cols[3]);
			int mKB = Integer.parseInt(cols[4]);
			int it = Integer.parseInt(cols[5]);
			int outLen = Integer.parseInt(cols[6]);
			String expected = cols[7];
			return new Argon2Case(name, pwd, salt, p, mKB, it, outLen, expected);
		});
	}

	@ParameterizedTest(name = "{index}: {0}")
	@MethodSource("argon2idVectors")
	@DisplayName("Argon2id v1.3: derived output must match expected")
	void argon2id_vectors(Argon2Case c) {
		byte[] out = new byte[c.outLen];

		Argon2BytesGenerator.Argon2Parameters params =
			new Argon2BytesGenerator.Argon2Parameters.Builder()
			.withType(Argon2BytesGenerator.Argon2Parameters.ARGON2_id)
			.withVersion(Argon2BytesGenerator.Argon2Parameters.ARGON2_VERSION_13)
			.withMemoryAsKB(c.memoryKB)
			.withIterations(c.iterations)
			.withLanes(c.parallelism)
			.withSalt(c.salt)
			.build();

		Argon2BytesGenerator argon2 = new Argon2BytesGenerator();
		argon2.init(params);
		argon2.generateBytes(c.password, out);

		assertThat("Argon2id mismatch for " + c.name,
				   toLowerHex(bytesToHex(out)), is(c.expectedLower));
	}

	// ---------------------------------------------------------------------
	// Chunked stream cipher tests (ChunkedPoly1305Cipher)
	// ---------------------------------------------------------------------

	private static final SecureRandom RNG = new SecureRandom();
	private static final boolean statsEnabled = false;

	// Wire-format constants (align with ChunkedPoly1305Cipher). Use the class constants to avoid drift.
	private static final byte[] MAGIC = ChunkedPoly1305Cipher.MAGIC;
	private static final int NONCE_BASE_LEN = ChunkedPoly1305Cipher.NONCE_BASE_LEN;
	private static final int HEADER_LEN = ChunkedPoly1305Cipher.HEADER_LEN; // 13 bytes
	private static final int TAG_LEN = ChunkedPoly1305Cipher.TAG_LEN;
	private static final int PREAMBLE_LEN = MAGIC.length + NONCE_BASE_LEN; // 20 bytes

	// Run all chunked tests for both ciphers: 0 = QZE512 (default), 1 = XChaCha20
	static Stream<Integer> cipherIds() { return Stream.of(0, 1); }

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encrypt/Decrypt correctness (various sizes & both read modes)")
	void chunked_encrypt_decrypt_various(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		int[] chunkSizes = { 1, 2, 7, 16, 31, 32, 64, 128, 1024, 4096 };
		int[] lens = {
			0, 1, 15, 16, 17,
			31, 32, 33,
			63, 64, 65,
			127, 128, 129,
			1023, 1024, 1025,
			13 * 1024 + 7
		};

		for (int chunk : chunkSizes) {
			for (int len : lens) {
				byte[] plain = random(len);
				byte[] enc = encrypt(plain, key, mac, base, chunk, true, cipherId);
				// bulk
				byte[] dec = decryptAll(enc, key, mac, base, 0, cipherId);
				assertArrayEquals(plain, dec, "decrypted != original (bulk), chunk=" + chunk + " len=" + plain.length);
				// single bytes
				byte[] dec2 = decryptAllSingleBytes(enc, key, mac, base, 0, cipherId);
				assertArrayEquals(plain, dec2, "decrypted != original (single-byte), chunk=" + chunk + " len=" + plain.length);
			}
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Flush and final chunk handling")
	void chunked_flush_and_final(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		int chunk = 32;
		byte[] plain = random(32); // 30 + 2 below ensures two chunks

		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		OutputStream encOut = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, chunk, statsEnabled, cipherId);

		encOut.write(plain, 0, 30);
		encOut.flush(); // non-last chunk
		encOut.write(plain, 30, 2);
		encOut.close(); // last chunk

		byte[] enc = bout.toByteArray();
		byte[] dec = decryptAll(enc, key, mac, base, 0, cipherId);
		assertArrayEquals(plain, dec, "flush/final mismatch");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("MAC failure: ciphertext bit flip")
	void chunked_mac_failure_ciphertext_flip(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		int chunk = 32;

		byte[] plain = random(100);
		byte[] enc = encrypt(plain, key, mac, base, chunk, true, cipherId);

		byte[] mutated = enc.clone();
		int off = firstChunkCiphertextOffset(mutated);
		assertTrue(off >= 0, "failed to locate first chunk");
		mutated[off] ^= 0x01;

		expectAuthIOExceptionOnDecrypt(mutated, key, mac, base, cipherId);
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("MAC failure: tag bit flip and poisoned stream")
	void chunked_mac_failure_tag_flip_and_poisoned(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		int chunk = 64;

		byte[] plain = random(200);
		byte[] enc = encrypt(plain, key, mac, base, chunk, true, cipherId);

		byte[] mutated = enc.clone();
		int tagOff = firstChunkTagOffset(mutated);
		assertTrue(tagOff >= 0, "failed to locate first chunk tag");
		mutated[tagOff] ^= (byte) 0x80;

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> drain(dec), "expected IOException due to invalid MAC");
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to poisoned stream");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Unsupported flags in header")
	void chunked_unsupported_flags_header(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(10), key, mac, base, 32, true, cipherId);
		byte[] mutated = enc.clone();

		int hdrOff = PREAMBLE_LEN;
		assertTrue(mutated.length >= hdrOff + HEADER_LEN, "short stream");
		mutated[hdrOff + 12] = 0x02; // unknown flag

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> drain(dec), "expected IOException due to unsupported flags");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Invalid magic in preamble")
	void chunked_invalid_magic(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(5), key, mac, base, 8, true, cipherId);
		byte[] mutated = enc.clone();
		assertTrue(mutated.length >= 4, "short stream");
		mutated[0] = 'B'; mutated[1] = 'A'; mutated[2] = 'D'; mutated[3] = '!';

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to invalid magic");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Nonce base mismatch (header vs preamble expectation)")
	void chunked_nonce_base_mismatch(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		byte[] wrongExpectedBase = random(16);

		byte[] enc = encrypt(random(50), key, mac, base, 16, true, cipherId);

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), wrongExpectedBase, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to nonce base mismatch");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Truncated: preamble nonce base")
	void chunked_truncated_preamble_nonce(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(1), key, mac, base, 8, true, cipherId);
		int cut = 4 + 5; // only 5 bytes of nonce
		byte[] truncated = Arrays.copyOf(enc, Math.min(enc.length, cut));

		ByteArrayInputStream bin = new ByteArrayInputStream(truncated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(EOFException.class, () -> dec.read(), "expected EOFException due to truncated nonce base");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Truncated: header")
	void chunked_truncated_header(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(100), key, mac, base, 32, true, cipherId);
		int cut = PREAMBLE_LEN + (HEADER_LEN - 1);
		byte[] truncated = Arrays.copyOf(enc, Math.min(enc.length, cut));

		ByteArrayInputStream bin = new ByteArrayInputStream(truncated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(EOFException.class, () -> dec.read(), "expected EOFException due to truncated header");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Truncated: ciphertext")
	void chunked_truncated_ciphertext(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(150), key, mac, base, 64, true, cipherId);
		int hdrOff = PREAMBLE_LEN;
		int ctLen = (int) u32le(enc, hdrOff + 8);
		int cut = PREAMBLE_LEN + HEADER_LEN + (ctLen - 1);

		byte[] truncated = Arrays.copyOf(enc, Math.min(enc.length, cut));

		ByteArrayInputStream bin = new ByteArrayInputStream(truncated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(EOFException.class, () -> dec.read(), "expected EOFException due to truncated ciphertext");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Truncated: tag")
	void chunked_truncated_tag(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(150), key, mac, base, 64, true, cipherId);
		int hdrOff = PREAMBLE_LEN;
		int ctLen = (int) u32le(enc, hdrOff + 8);
		int cut = PREAMBLE_LEN + HEADER_LEN + ctLen + (TAG_LEN - 5);

		byte[] truncated = Arrays.copyOf(enc, Math.min(enc.length, cut));

		ByteArrayInputStream bin = new ByteArrayInputStream(truncated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(EOFException.class, () -> dec.read(), "expected EOFException due to truncated tag");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Chunk size exceeds maxChunkSize at decrypt")
	void chunked_max_chunk_exceeded(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		int chunk = 256;
		byte[] plain = random(300);
		byte[] enc = encrypt(plain, key, mac, base, chunk, false, cipherId);

		int maxChunkSize = 128;

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, maxChunkSize, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to chunk size exceeding maxChunkSize");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Out-of-order chunks (sequence mismatch)")
	void chunked_sequence_reordered(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		int chunk = 32;
		byte[] plain = random(100);
		byte[] enc = encrypt(plain, key, mac, base, chunk, true, cipherId);

		Chunk first = parseChunk(enc, PREAMBLE_LEN);
		Chunk second = parseChunk(enc, first.endOffset);
		assertNotNull(first, "stream must contain at least two chunks");
		assertNotNull(second, "stream must contain at least two chunks");

		byte[] mutated = new byte[enc.length];
		System.arraycopy(enc, 0, mutated, 0, PREAMBLE_LEN);
		int off = PREAMBLE_LEN;
		System.arraycopy(enc, second.startOffset, mutated, off, second.totalLen);
		off += second.totalLen;
		System.arraycopy(enc, first.startOffset, mutated, off, first.totalLen);
		off += first.totalLen;
		if (off < enc.length) {
			System.arraycopy(enc, second.endOffset, mutated, off, enc.length - second.endOffset);
		}

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> drain(dec), "expected IOException due to invalid sequence after reordering");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decrypt via InputStream that sometimes returns 0 bytes")
	void chunked_zero_read_wrapper(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] plain = random(4096 + 333);
		byte[] enc = encrypt(plain, key, mac, base, 512, true, cipherId);

		InputStream noisy = new ZeroReadInputStream(new ByteArrayInputStream(enc));
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(noisy, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		byte[] out = readAll(dec);
		dec.close();
		assertArrayEquals(plain, out, "zero-read wrapper decrypt mismatch");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decrypt with wrong keys (encKey and macKey)")
	void chunked_wrong_keys(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] plain = random(2048);
		byte[] enc = encrypt(plain, key, mac, base, 256, true, cipherId);

		byte[] wrongKey = key.clone();
		wrongKey[0] ^= 0x55;
		expectAuthIOExceptionOnDecrypt(enc, wrongKey, mac, base, cipherId);

		byte[] wrongMac = mac.clone();
		wrongMac[1] ^= (byte) 0xA3;
		expectAuthIOExceptionOnDecrypt(enc, key, wrongMac, base, cipherId);
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Empty input (only final empty chunk)")
	void chunked_empty_input(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(new byte[0], key, mac, base, 128, true, cipherId);

		byte[] dec = decryptAll(enc, key, mac, base, 0, cipherId);
		assertEquals(0, dec.length, "expected empty plaintext");

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream in = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		int v = in.read();
		assertEquals(-1, v, "expected immediate EOF on read()");
		in.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Trailing bytes after last chunk are ignored by decrypt")
	void chunked_trailing_bytes_ignored(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] plain = random(777);
		byte[] enc = encrypt(plain, key, mac, base, 128, true, cipherId);

		byte[] extra = random(31);
		byte[] mutated = new byte[enc.length + extra.length];
		System.arraycopy(enc, 0, mutated, 0, enc.length);
		System.arraycopy(extra, 0, mutated, enc.length, extra.length);

		byte[] dec = decryptAll(mutated, key, mac, base, 0, cipherId);
		assertArrayEquals(plain, dec, "trailing bytes should be ignored by decrypt");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: invalid nonce base length")
	void chunked_invalid_nonce_base_length_encryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base15 = random(15);
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), key.clone(), mac.clone(), base15, 64, statsEnabled, cipherId),
		"expected IllegalArgumentException due to invalid nonce base length (encryptor)");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: all-zero nonce base rejected")
	void chunked_all_zero_nonce_base_encryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] baseZero = new byte[16];
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), key.clone(), mac.clone(), baseZero, 64, statsEnabled, cipherId),
		"expected IllegalArgumentException due to all-zero nonce base (encryptor)");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor: invalid expected nonce base length")
	void chunked_invalid_expected_nonce_base_length_decryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] wrongExpectedBase = random(15);
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(new ByteArrayInputStream(new byte[0]), key.clone(), mac.clone(), wrongExpectedBase, 0, statsEnabled, cipherId),
		"expected IllegalArgumentException due to invalid expected nonce base length (decryptor)");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor: all-zero expected nonce base rejected")
	void chunked_all_zero_expected_nonce_base_decryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] zeroExpectedBase = new byte[16];
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(new ByteArrayInputStream(new byte[0]), key.clone(), mac.clone(), zeroExpectedBase, 0, statsEnabled, cipherId),
		"expected IllegalArgumentException due to all-zero expected nonce base (decryptor)");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: invalid chunk size = 0")
	void chunked_invalid_chunk_size_zero_encryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), key.clone(), mac.clone(), base, 0, statsEnabled, cipherId),
		"expected IllegalArgumentException due to chunkSize == 0");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: invalid chunk size < 0")
	void chunked_invalid_chunk_size_negative_encryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), key.clone(), mac.clone(), base, -128, statsEnabled, cipherId),
		"expected IllegalArgumentException due to chunkSize < 0");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: null keys")
	void chunked_null_keys_encryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), null, mac.clone(), base, 64, statsEnabled, cipherId),
		"expected IllegalArgumentException due to null encKey");

		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), key.clone(), null, base, 64, statsEnabled, cipherId),
		"expected IllegalArgumentException due to null macKey");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor: null keys")
	void chunked_null_keys_decryptor(int cipherId) {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(new ByteArrayInputStream(new byte[0]), null, mac.clone(), base, 0, statsEnabled, cipherId),
		"expected IllegalArgumentException due to null encKey");

		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(new ByteArrayInputStream(new byte[0]), key.clone(), null, base, 0, statsEnabled, cipherId),
		"expected IllegalArgumentException due to null macKey");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: sequence overflow triggers IOException")
	void chunked_sequence_overflow_encryptor(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream enc =
			new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, 8, statsEnabled, cipherId);

		try {
			enc.write(new byte[]{ 0x41 });
			Field f = enc.getClass().getDeclaredField("seqNo");
			f.setAccessible(true);
			f.setLong(enc, -1L);

			assertThrows(IOException.class, enc::flush, "expected IOException (sequence overflow)");
		} finally {
			try { enc.close(); } catch (Throwable ignore) {}
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Truncated: preamble magic")
	void chunked_truncated_preamble_magic(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(10), key, mac, base, 16, true, cipherId);
		byte[] truncated = Arrays.copyOf(enc, 3); // less than 4-byte magic

		ByteArrayInputStream bin = new ByteArrayInputStream(truncated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(EOFException.class, () -> dec.read(), "expected EOFException due to truncated magic");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor read(byte[], off, len) bounds checks")
	void chunked_read_bounds_checks(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(10), key, mac, base, 16, true, cipherId);
		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);

		byte[] buf = new byte[10];

		assertThrows(IndexOutOfBoundsException.class, () -> dec.read(buf, -1, 5), "negative off");
		assertThrows(IndexOutOfBoundsException.class, () -> dec.read(buf, 0, -1), "negative len");
		assertThrows(IndexOutOfBoundsException.class, () -> dec.read(buf, 8, 5), "off > b.length - len");

		dec.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: invalid encKey length")
	void chunked_invalid_enc_key_length_encryptor(int cipherId) {
		byte[] badKey = random(63);
		byte[] mac = random(32);
		byte[] base = random(16);
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(new ByteArrayOutputStream(), badKey, mac.clone(), base, 16, statsEnabled, cipherId),
		"expected IllegalArgumentException due to invalid encKey length (encryptor)");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor: invalid encKey length")
	void chunked_invalid_enc_key_length_decryptor(int cipherId) {
		byte[] badKey = random(63);
		byte[] mac = random(32);
		byte[] base = random(16);
		assertThrows(IllegalArgumentException.class,
					 () -> new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(new ByteArrayInputStream(new byte[0]), badKey, mac.clone(), base, 0, statsEnabled, cipherId),
		"expected IllegalArgumentException due to invalid encKey length (decryptor)");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor write(byte[],off,len) bounds checks")
	void chunked_encryptor_write_bounds_checks(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		OutputStream enc = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, 16, statsEnabled, cipherId);
		byte[] buf = new byte[10];

		assertThrows(IndexOutOfBoundsException.class, () -> enc.write(buf, -1, 5), "negative off (encryptor)");
		assertThrows(IndexOutOfBoundsException.class, () -> enc.write(buf, 0, -1), "negative len (encryptor)");
		assertThrows(IndexOutOfBoundsException.class, () -> enc.write(buf, 8, 5), "off > b.length - len (encryptor)");

		enc.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor write(null,off,len) throws NPE")
	void chunked_encryptor_write_null_buffer(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		OutputStream enc = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, 16, statsEnabled, cipherId);
		assertThrows(NullPointerException.class, () -> enc.write(null, 0, 1), "write(null,off,len)");
		enc.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: write after close")
	void chunked_write_after_close_encryptor(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		OutputStream enc = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, 16, statsEnabled, cipherId);
		enc.close();
		assertThrows(IOException.class, () -> enc.write(0x41), "write() after close()");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: flush after close")
	void chunked_flush_after_close_encryptor(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		OutputStream enc = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, 16, statsEnabled, cipherId);
		enc.close();
		assertThrows(IOException.class, enc::flush, "flush() after close()");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decrypt without expected nonce base (null accepted)")
	void chunked_decrypt_without_expected_nonce_base(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		byte[] plain = random(777);
		byte[] enc = encrypt(plain, key, mac, base, 64, true, cipherId);

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), null, 0, statsEnabled, cipherId);
		byte[] out = readAll(dec);
		dec.close();
		assertArrayEquals(plain, out, "decrypt mismatch without expectedNonceBase");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decrypt with negative maxChunkSize accepted")
	void chunked_negative_max_chunk_size_ok(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		byte[] plain = random(2049);
		byte[] enc = encrypt(plain, key, mac, base, 512, true, cipherId);

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, -123, statsEnabled, cipherId);
		byte[] out = readAll(dec);
		dec.close();
		assertArrayEquals(plain, out, "decrypt mismatch with negative maxChunkSize");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor read(byte[],off,0) must return 0")
	void chunked_read_len_zero(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		byte[] enc = encrypt(random(10), key, mac, base, 16, true, cipherId);

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		byte[] buf = new byte[8];
		int n = dec.read(buf, 3, 0);
		assertEquals(0, n, "read(len==0) must return 0");
		dec.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Decryptor read(null,off,len) throws NPE")
	void chunked_read_null_buffer(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);
		byte[] enc = encrypt(random(10), key, mac, base, 16, true, cipherId);

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		assertThrows(NullPointerException.class, () -> dec.read(null, 0, 1), "read(null,off,len)");
		dec.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Sequence mismatch on first chunk (mutated header)")
	void chunked_sequence_mismatch_simple(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(30), key, mac, base, 16, true, cipherId);
		byte[] mutated = enc.clone();
		assertTrue(mutated.length >= PREAMBLE_LEN + HEADER_LEN, "short stream");
		mutated[PREAMBLE_LEN] = 0x01; // seq from 0 -> 1

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to invalid sequence on first chunk");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Header ptLen > Integer.MAX_VALUE rejected before MAC")
	void chunked_header_ptlen_too_large(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(10), key, mac, base, 8, true, cipherId);
		byte[] mutated = enc.clone();
		assertTrue(mutated.length >= PREAMBLE_LEN + HEADER_LEN, "short stream");
		int off = PREAMBLE_LEN + 8;
		mutated[off    ] = 0x00;
		mutated[off + 1] = 0x00;
		mutated[off + 2] = 0x00;
		mutated[off + 3] = (byte) 0x80; // 0x80000000

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to ptLen > Integer.MAX_VALUE");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Unsupported flags on second chunk")
	void chunked_unsupported_flags_second_chunk(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(300), key, mac, base, 64, true, cipherId);
		Chunk first = parseChunk(enc, PREAMBLE_LEN);
		Chunk second = parseChunk(enc, first != null ? first.endOffset : PREAMBLE_LEN);
		assertNotNull(first, "stream must contain at least two chunks");
		assertNotNull(second, "stream must contain at least two chunks");

		byte[] mutated = enc.clone();
		mutated[second.startOffset + 12] = 0x02; // unknown flag

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> drain(dec), "expected IOException due to unsupported flags in second chunk");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("EOF after fully reading non-empty stream")
	void chunked_eof_after_all_read(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] plain = random(150);
		byte[] enc = encrypt(plain, key, mac, base, 32, true, cipherId);

		ByteArrayInputStream bin = new ByteArrayInputStream(enc);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);

		byte[] buf = new byte[64];
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		int r;
		while ((r = dec.read(buf)) != -1) {
			bout.write(buf, 0, r);
		}
		assertArrayEquals(plain, bout.toByteArray(), "decrypted != original before EOF");

		int v = dec.read();
		assertEquals(-1, v, "expected EOF (-1) after fully reading stream");
		dec.close();
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Preamble nonceBase all-zero rejected")
	void chunked_preamble_all_zero_nonce_base(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(20), key, mac, base, 16, true, cipherId);
		byte[] mutated = enc.clone();
		assertTrue(mutated.length >= 4 + NONCE_BASE_LEN, "short stream");
		for (int i = 4; i < 4 + NONCE_BASE_LEN; i++) mutated[i] = 0;

		ByteArrayInputStream bin = new ByteArrayInputStream(mutated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(IOException.class, () -> dec.read(), "expected IOException due to all-zero nonceBase in preamble");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Truncated right after preamble")
	void chunked_truncated_just_after_preamble(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		byte[] enc = encrypt(random(20), key, mac, base, 16, true, cipherId);
		byte[] truncated = Arrays.copyOf(enc, PREAMBLE_LEN);

		ByteArrayInputStream bin = new ByteArrayInputStream(truncated);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(bin, key.clone(), mac.clone(), base, 0, statsEnabled, cipherId);
		try {
			assertThrows(EOFException.class, () -> dec.read(), "expected EOFException due to missing header after preamble");
		} finally {
			dec.close();
		}
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("Encryptor: sequence overflow on close()")
	void chunked_seq_overflow_on_close_encryptor(int cipherId) throws Exception {
		byte[] key = random(cipherId == 1 ? 32 : 64);
		byte[] mac = random(32);
		byte[] base = random(16);

		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream enc =
			new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(bout, key.clone(), mac.clone(), base, 8, statsEnabled, cipherId);

		Field f = enc.getClass().getDeclaredField("seqNo");
		f.setAccessible(true);
		f.setLong(enc, -1L);

		assertThrows(IOException.class, enc::close, "expected IOException (sequence overflow) on close()");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("End-to-end: TAR -> Encrypt -> Decrypt -> TAR roundtrip (no GZIP)")
	void end_to_end_roundtrip_plain_tar(int cipherId) throws Exception {
		byte[] fileA = random(100);
		byte[] fileB = random(10_000);

		// Build TAR in memory (no GZIP)
		ByteArrayOutputStream tarOutBuf = new ByteArrayOutputStream();
		TarOutputStream tarOut = new TarOutputStream(tarOutBuf);

		// Directory entry
		TarEntry dir = new TarEntry("dir/");
		dir.setDirectory(true);
		tarOut.putNextEntry(dir); // auto-closes dir entry

		// File "dir/a.txt"
		TarEntry a = new TarEntry("dir/a.txt");
		a.setSize(fileA.length);
		tarOut.putNextEntry(a);
		tarOut.write(fileA);
		tarOut.closeEntry();

		// File "b.bin"
		TarEntry b = new TarEntry("b.bin");
		b.setSize(fileB.length);
		tarOut.putNextEntry(b);
		tarOut.write(fileB);
		tarOut.closeEntry();

		tarOut.close();
		byte[] plainTar = tarOutBuf.toByteArray();

		// Encrypt
		byte[] encKey = random(cipherId == 1 ? 32 : 64);
		byte[] macPrime = random(32);
		byte[] base = random(16);
		if (allZero(base)) base[0] = 1;

		ByteArrayOutputStream encBuf = new ByteArrayOutputStream();
		OutputStream encOut = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(
			encBuf, encKey.clone(), macPrime.clone(), base, 256, false, cipherId);
		encOut.write(plainTar);
		encOut.close();
		byte[] ciphertext = encBuf.toByteArray();

		// Decrypt
		ByteArrayInputStream cin = new ByteArrayInputStream(ciphertext);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
			cin, encKey.clone(), macPrime.clone(), base, 0, false, cipherId);
		byte[] recoveredTar = readAll(dec);
		dec.close();

		// Read TAR back and compare files
		TarInputStream tin = new TarInputStream(new ByteArrayInputStream(recoveredTar));
		java.util.Map<String, byte[]> files = new java.util.HashMap<>();
		TarEntry e;
		while ((e = tin.getNextEntry()) != null) {
			if (e.isDirectory()) { continue; }
			if (e.getTypeFlag() == 'x' || e.getTypeFlag() == 'g' || e.getTypeFlag() == 'L') {
				drain(tin); // skip metadata entries
				continue;
			}
			ByteArrayOutputStream bout = new ByteArrayOutputStream();
			int r; byte[] buf = new byte[1024];
			while ((r = tin.read(buf)) != -1) {
				bout.write(buf, 0, r);
			}
			files.put(e.getName(), bout.toByteArray());
		}
		tin.close();

		assertArrayEquals(fileA, files.get("dir/a.txt"), "Roundtrip mismatch for dir/a.txt");
		assertArrayEquals(fileB, files.get("b.bin"), "Roundtrip mismatch for b.bin");
	}

	@ParameterizedTest
	@MethodSource("cipherIds")
	@DisplayName("End-to-end: TAR.GZ -> Encrypt -> Decrypt -> GUNZIP -> TAR roundtrip")
	void end_to_end_roundtrip_gzip_tar(int cipherId) throws Exception {
		byte[] fileA = random(321);
		byte[] fileB = random(4096 + 7);

		// Build TAR.GZ in memory
		ByteArrayOutputStream gzBuf = new ByteArrayOutputStream();
		GZIPOutputStream gz = new GZIPOutputStream(gzBuf);
		TarOutputStream tarOut = new TarOutputStream(gz);

		TarEntry a = new TarEntry("a.txt");
		a.setSize(fileA.length);
		tarOut.putNextEntry(a);
		tarOut.write(fileA);
		tarOut.closeEntry();

		TarEntry b = new TarEntry("nested/b.bin");
		b.setSize(fileB.length);
		tarOut.putNextEntry(b);
		tarOut.write(fileB);
		tarOut.closeEntry();

		tarOut.close(); // also closes GZIP
		byte[] tarGz = gzBuf.toByteArray();

		// Encrypt
		byte[] encKey = random(cipherId == 1 ? 32 : 64);
		byte[] macPrime = random(32);
		byte[] base = random(16);
		if (allZero(base)) base[0] = 1;

		ByteArrayOutputStream encBuf = new ByteArrayOutputStream();
		OutputStream encOut = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(
			encBuf, encKey.clone(), macPrime.clone(), base, 512, false, cipherId);
		encOut.write(tarGz);
		encOut.close();
		byte[] ciphertext = encBuf.toByteArray();

		// Decrypt
		ByteArrayInputStream cin = new ByteArrayInputStream(ciphertext);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
			cin, encKey.clone(), macPrime.clone(), base, 0, false, cipherId);
		byte[] recoveredGz = readAll(dec);
		dec.close();

		// Gunzip then read TAR entries
		GZIPInputStream gin = new GZIPInputStream(new ByteArrayInputStream(recoveredGz));
		byte[] recoveredTar = readAll(gin);
		gin.close();

		TarInputStream tin = new TarInputStream(new ByteArrayInputStream(recoveredTar));
		java.util.Map<String, byte[]> files = new java.util.HashMap<>();
		TarEntry e;
		while ((e = tin.getNextEntry()) != null) {
			if (e.isDirectory()) { continue; }
			if (e.getTypeFlag() == 'x' || e.getTypeFlag() == 'g' || e.getTypeFlag() == 'L') {
				drain(tin);
				continue;
			}
			ByteArrayOutputStream bout = new ByteArrayOutputStream();
			int r; byte[] buf = new byte[1024];
			while ((r = tin.read(buf)) != -1) {
				bout.write(buf, 0, r);
			}
			files.put(e.getName(), bout.toByteArray());
		}
		tin.close();

		assertArrayEquals(fileA, files.get("a.txt"), "Roundtrip mismatch for a.txt");
		assertArrayEquals(fileB, files.get("nested/b.bin"), "Roundtrip mismatch for nested/b.bin");
	}

	// ---------------------------------------------------------------------
	// Utilities
	// ---------------------------------------------------------------------

	private static Stream<String[]> readTsv(String resourcePath) {
		InputStream in = Test.class.getResourceAsStream(resourcePath);
		if (in == null) throw new IllegalStateException("Resource not found: " + resourcePath);
		try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
			java.util.List<String> lines = br.lines().collect(Collectors.toList());
			return lines.stream()
				.skip(1) // skip header
				.map(String::trim)
			.filter(line -> !line.isEmpty())
			.filter(line -> !line.startsWith("#"))
			.map(line -> line.split("\\t", -1)); // keep empty fields
		} catch (IOException ioe) {
			throw new IllegalStateException("Failed to read resource: " + resourcePath, ioe);
		}
	}

	private static byte[] parseSpec(String spec) {
		if (spec == null) return new byte[0];
		spec = spec.trim();
		if (spec.isEmpty() || spec.equalsIgnoreCase("empty")) return new byte[0];

		if (spec.startsWith("hex:")) {
			return hexToBytes(spec.substring(4));
		} else if (spec.startsWith("txt:")) {
			String raw = spec.substring(4);
			return unescape(raw).getBytes(StandardCharsets.UTF_8);
		} else if (spec.startsWith("b64:")) {
			return Base64.getDecoder().decode(spec.substring(4));
		} else if (spec.startsWith("zero:")) {
			int n = Integer.parseInt(spec.substring(5));
			if (n < 0) throw new IllegalArgumentException("zero:N requires N >= 0");
			return new byte[n];
		} else if (spec.startsWith("inc:")) {
			// inc:LEN[:START]
			String[] p = spec.split(":", -1);
			if (p.length < 2) throw new IllegalArgumentException("inc requires LEN");
			int len = Integer.parseInt(p[1]);
			if (len < 0) throw new IllegalArgumentException("inc: LEN must be >= 0");
			int start = (p.length >= 3 && !p[2].isEmpty()) ? parseIntFlexible(p[2]) : 0;
			byte[] out = new byte[len];
			int v = start;
			for (int i = 0; i < len; i++, v++) out[i] = (byte) (v & 0xFF);
			return out;
		} else if (spec.startsWith("repbyte:")) {
			// repbyte:HH:N
			String[] p = spec.split(":", -1);
			if (p.length < 3) throw new IllegalArgumentException("repbyte requires HH:N");
			int b = Integer.parseInt(p[1], 16);
			int n = Integer.parseInt(p[2]);
			if (n < 0) throw new IllegalArgumentException("repbyte: N must be >= 0");
			byte[] out = new byte[n];
			for (int i = 0; i < n; i++) out[i] = (byte) b;
			return out;
		} else if (spec.startsWith("repseq:")) {
			// repseq:HEX:TOTAL
			String[] p = spec.split(":", -1);
			if (p.length < 3) throw new IllegalArgumentException("repseq requires HEX:TOTAL");
			byte[] seq = hexToBytes(p[1]);
			int total = Integer.parseInt(p[2]);
			if (total < 0) throw new IllegalArgumentException("repseq: TOTAL must be >= 0");
			if (seq.length == 0 && total > 0) throw new IllegalArgumentException("repseq: HEX must not be empty when TOTAL > 0");
			byte[] out = new byte[total];
			for (int i = 0; i < total; i++) out[i] = seq[i % seq.length];
			return out;
		} else if (spec.startsWith("rnd:")) {
			// rnd:N:SEED
			String[] p = spec.split(":", -1);
			if (p.length < 3) throw new IllegalArgumentException("rnd requires N:SEED");
			int n = Integer.parseInt(p[1]);
			if (n < 0) throw new IllegalArgumentException("rnd: N must be >= 0");
			long seed = parseLongFlexible(p[2]);
			Random rnd = new Random(seed);
			byte[] out = new byte[n];
			rnd.nextBytes(out);
			return out;
		} else {
			// As a convenience, accept bare hex (no prefix) if it looks like hex
			if (spec.matches("(?i)^[0-9a-f]+$") && (spec.length() % 2 == 0)) {
				return hexToBytes(spec);
			}
			// Otherwise, treat as plain text
			return spec.getBytes(StandardCharsets.UTF_8);
		}
	}

	private static String unescape(String s) {
		// Supports \n, \r, \t, \\, \xHH
		StringBuilder out = new StringBuilder(s.length());
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c != '\\') {
				out.append(c);
				continue;
			}
			if (i + 1 >= s.length()) { out.append('\\'); break; }
			char n = s.charAt(++i);
			switch (n) {
				case 'n': out.append('\n'); break;
				case 'r': out.append('\r'); break;
				case 't': out.append('\t'); break;
				case '\\': out.append('\\'); break;
				case 'x':
					if (i + 2 < s.length()) {
						int hi = Character.digit(s.charAt(i + 1), 16);
						int lo = Character.digit(s.charAt(i + 2), 16);
						if (hi >= 0 && lo >= 0) {
							out.append((char) ((hi << 4) | lo));
							i += 2;
							break;
						}
					}
					out.append("\\x"); // fallback
					break;
				default: out.append(n);
			}
		}
		return out.toString();
	}

	private static String stripSpaces(String s) {
		StringBuilder sb = new StringBuilder(s.length());
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (!Character.isWhitespace(c)) sb.append(c);
		}
		return sb.toString();
	}

	private static byte[] hexToBytes(String hex) {
		Objects.requireNonNull(hex, "hex");
		String h = stripSpaces(hex);
		if ((h.length() & 1) != 0) {
			throw new IllegalArgumentException("Invalid hex length: " + h.length());
		}
		int len = h.length();
		byte[] out = new byte[len / 2];
		for (int i = 0; i < len; i += 2) {
			int hi = Character.digit(h.charAt(i), 16);
			int lo = Character.digit(h.charAt(i + 1), 16);
			if (hi < 0 || lo < 0) {
				throw new IllegalArgumentException("Invalid hex at pos " + i + ": " + h.substring(i, Math.min(i+2, len)));
			}
			out[i / 2] = (byte) ((hi << 4) | lo);
		}
		return out;
	}

	private static final char[] HEX = "0123456789abcdef".toCharArray();

	private static String bytesToHex(byte[] b) {
		char[] out = new char[b.length * 2];
		for (int i = 0, j = 0; i < b.length; i++) {
			int v = b[i] & 0xFF;
			out[j++] = HEX[v >>> 4];
			out[j++] = HEX[v & 0x0F];
		}
		return new String(out);
	}

	private static String toLowerHex(String hex) {
		return hex == null ? null : hex.replaceAll("\\s+", "").toLowerCase();
	}

	private static byte[] slice(byte[] a, int from, int to) {
		int n = Math.max(0, to - from);
		byte[] out = new byte[n];
		System.arraycopy(a, from, out, 0, n);
		return out;
	}

	private static boolean allZero(byte[] a) {
		for (byte b : a) if (b != 0) return false;
		return true;
	}

	private static long parseLongFlexible(String s) {
		String t = s.trim().toLowerCase().replace("_", "");
		if (t.endsWith("l")) t = t.substring(0, t.length() - 1);
		if (t.startsWith("0x")) {
			return Long.parseUnsignedLong(t.substring(2), 16);
		}
		return Long.parseLong(t);
	}

	private static int parseIntFlexible(String s) {
		String t = s.trim().toLowerCase().replace("_", "");
		if (t.startsWith("0x")) {
			return Integer.parseUnsignedInt(t.substring(2), 16);
		}
		return Integer.parseInt(t);
	}

	// ===== Additional helpers for ChunkedPoly1305Cipher tests =====

	private static byte[] encrypt(byte[] plaintext, byte[] encKey, byte[] macKey, byte[] nonceBase,
	                              int chunkSize, boolean writeInSegments, int cipherId) throws IOException {
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		OutputStream encOut = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(
			bout, encKey.clone(), macKey.clone(), nonceBase, chunkSize, statsEnabled, cipherId);
		if (!writeInSegments) {
			encOut.write(plaintext);
		} else {
			int off = 0;
			while (off < plaintext.length) {
				int remaining = plaintext.length - off;
				int seg = Math.min(remaining, 1 + RNG.nextInt(Math.max(1, chunkSize)));
				encOut.write(plaintext, off, seg);
				off += seg;
				if (RNG.nextBoolean()) {
					encOut.flush();
				}
			}
		}
		encOut.close();
		return bout.toByteArray();
	}

	private static byte[] encrypt(byte[] plaintext, byte[] encKey, byte[] macKey, byte[] nonceBase,
	                              int chunkSize, boolean writeInSegments) throws IOException {
		return encrypt(plaintext, encKey, macKey, nonceBase, chunkSize, writeInSegments, 0);
	}

	private static byte[] decryptAll(byte[] ciphertext, byte[] encKey, byte[] macKey,
	                                 byte[] expectedNonceBase, int expectedChunkSize, int cipherId) throws IOException {
		ByteArrayInputStream bin = new ByteArrayInputStream(ciphertext);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
			bin, encKey.clone(), macKey.clone(), expectedNonceBase, expectedChunkSize, statsEnabled, cipherId);
		byte[] out = readAll(dec);
		dec.close();
		return out;
	}

	private static byte[] decryptAll(byte[] ciphertext, byte[] encKey, byte[] macKey,
	                                 byte[] expectedNonceBase, int expectedChunkSize) throws IOException {
		return decryptAll(ciphertext, encKey, macKey, expectedNonceBase, expectedChunkSize, 0);
	}

	private static byte[] decryptAllSingleBytes(byte[] ciphertext, byte[] encKey, byte[] macKey,
	                                            byte[] expectedNonceBase, int expectedChunkSize, int cipherId) throws IOException {
		ByteArrayInputStream bin = new ByteArrayInputStream(ciphertext);
		InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
			bin, encKey.clone(), macKey.clone(), expectedNonceBase, expectedChunkSize, statsEnabled, cipherId);
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		int v;
		while ((v = dec.read()) != -1) {
			bout.write(v);
		}
		dec.close();
		return bout.toByteArray();
	}

	private static byte[] decryptAllSingleBytes(byte[] ciphertext, byte[] encKey, byte[] macKey,
	                                            byte[] expectedNonceBase, int expectedChunkSize) throws IOException {
		return decryptAllSingleBytes(ciphertext, encKey, macKey, expectedNonceBase, expectedChunkSize, 0);
	}

	private static void expectAuthIOExceptionOnDecrypt(byte[] ciphertext, byte[] encKey, byte[] macKey,
													   byte[] expectedNonceBase, int cipherId) {
		ByteArrayInputStream bin = new ByteArrayInputStream(ciphertext);
		try (InputStream dec = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
			bin, encKey.clone(), macKey.clone(), expectedNonceBase, 0, statsEnabled, cipherId)) {
			assertThrows(IOException.class, () -> drain(dec),
			"expected IOException but decrypt finished successfully");
		} catch (IOException e) {
			// dec construction may throw; that's acceptable in this expectation
		}
	}

	private static byte[] readAll(InputStream in) throws IOException {
		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		byte[] buf = new byte[8192];
		int r;
		while ((r = in.read(buf)) != -1) {
			bout.write(buf, 0, r);
		}
		return bout.toByteArray();
	}

	private static void drain(InputStream in) throws IOException {
		byte[] buf = new byte[1024];
		while (in.read(buf) != -1) { /* drain */ }
	}

	private static byte[] random(int n) {
		byte[] b = new byte[n];
		RNG.nextBytes(b);
		return b;
	}

	private static long u32le(byte[] b, int off) {
		return ((b[off] & 0xFFL)) |
			((b[off + 1] & 0xFFL) << 8) |
			((b[off + 2] & 0xFFL) << 16) |
			((b[off + 3] & 0xFFL) << 24);
	}

	private static int firstChunkCiphertextOffset(byte[] enc) {
		if (enc.length < PREAMBLE_LEN + HEADER_LEN) return -1;
		return PREAMBLE_LEN + HEADER_LEN;
	}

	private static int firstChunkTagOffset(byte[] enc) {
		if (enc.length < PREAMBLE_LEN + HEADER_LEN) return -1;
		int len = (int) u32le(enc, PREAMBLE_LEN + 8);
		int off = PREAMBLE_LEN + HEADER_LEN + len;
		if (enc.length < off + TAG_LEN) return -1;
		return off;
	}

	private static final class Chunk {
		final int startOffset;
		final int endOffset;
		final int totalLen;
		Chunk(int start, int end) {
			this.startOffset = start;
			this.endOffset = end;
			this.totalLen = end - start;
		}
	}

	private static Chunk parseChunk(byte[] enc, int start) {
		if (enc.length < start + HEADER_LEN) return null;
		int len = (int) u32le(enc, start + 8);
		int end = start + HEADER_LEN + len + TAG_LEN;
		if (enc.length < end) return null;
		return new Chunk(start, end);
	}

	// InputStream that returns 0 bytes intermittently
	private static final class ZeroReadInputStream extends InputStream {
		private final InputStream in;
		private int counter = 0;

		ZeroReadInputStream(InputStream in) {
			this.in = in;
		}

		@Override
		public int read() throws IOException {
			return in.read();
		}

		@Override
		public int read(byte[] b, int off, int len) throws IOException {
			counter++;
			if ((counter % 3) == 0 && len > 0) {
				return 0;
			}
			int cap = Math.max(1, Math.min(len, 1 + RNG.nextInt(37)));
			return in.read(b, off, cap);
		}

		@Override
		public void close() throws IOException {
			in.close();
		}
	}
}