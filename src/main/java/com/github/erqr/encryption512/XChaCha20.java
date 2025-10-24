package com.github.erqr.encryption512;

import java.util.Arrays;

/**
 * XChaCha20 keystream generator.
 *
 * Design notes:
 * - The 24-byte nonce and the 8-byte label are provided per call.
 * - Modified HChaCha20: before the rounds, w00 and w01 are incremented (mod 2^32)
 *   by LE32(label[0..3]) and LE32(label[4..7]) respectively (domain separation).
 * - 64-bit block counter is placed in w12 (low32) and w13 (high32).
 * - The XChaCha20 ChaCha phase uses the HChaCha-derived subkey, with nonce tail:
 *     w14 = LE32(nonce[16..19]), w15 = LE32(nonce[20..23]).
 * - To produce 128 bytes for each "logical" block (as expected by the pipeline),
 *   two consecutive 64-byte ChaCha blocks are generated at counters (ctr) and (ctr+1),
 *   then packed into 16 little-endian 64-bit words (long[]).
 *
 * Thread-safety:
 * - This implementation is not thread-safe due to the internal subkey cache.
 *   Use one instance per stream/session.
 */
public final class XChaCha20 implements StreamCipher {

	// ChaCha constants
	private static final int C0 = 0x61707865; // expa
	private static final int C1 = 0x3320646E; // nd 3
	private static final int C2 = 0x79622D32; // 2-by
	private static final int C3 = 0x6B206574; // te k

	// Key material (8x32-bit words)
	private final int[] key;

	private static final class SubKeyCache {
		long lab;  // LE64(label)
		long n0;   // LE64(nonce[0..7])
		long n1;   // LE64(nonce[8..15])
		final int[] sk = new int[8]; // s00..s07
		boolean valid;
	}

	private final SubKeyCache c0 = new SubKeyCache();
	private final SubKeyCache c1 = new SubKeyCache();
	private boolean toggle;

	// Derives HChaCha20 subkey (with label-mix) into out[0..7]
	private final void deriveSubKey(final byte[] label, final byte[] nonce, final int[] out) {
		final int lab0 = Pack.getLE32(label, 0);
		final int lab1 = Pack.getLE32(label, 4);

		int w00 = C0 + lab0;
		int w01 = C1 + lab1;
		int w02 = C2;
		int w03 = C3;

		int w04 = this.key[0], w05 = this.key[1], w06 = this.key[2], w07 = this.key[3];
		int w08 = this.key[4], w09 = this.key[5], w10 = this.key[6], w11 = this.key[7];

		int w12 = Pack.getLE32(nonce,  0);
		int w13 = Pack.getLE32(nonce,  4);
		int w14 = Pack.getLE32(nonce,  8);
		int w15 = Pack.getLE32(nonce, 12);

		for (int i = 0; i < 10; i++) {
			// columns
			w00 += w04; w12 ^= w00; w12 = Integer.rotateLeft(w12, 16);
			w08 += w12; w04 ^= w08; w04 = Integer.rotateLeft(w04, 12);
			w00 += w04; w12 ^= w00; w12 = Integer.rotateLeft(w12,  8);
			w08 += w12; w04 ^= w08; w04 = Integer.rotateLeft(w04,  7);

			w01 += w05; w13 ^= w01; w13 = Integer.rotateLeft(w13, 16);
			w09 += w13; w05 ^= w09; w05 = Integer.rotateLeft(w05, 12);
			w01 += w05; w13 ^= w01; w13 = Integer.rotateLeft(w13,  8);
			w09 += w13; w05 ^= w09; w05 = Integer.rotateLeft(w05,  7);

			w02 += w06; w14 ^= w02; w14 = Integer.rotateLeft(w14, 16);
			w10 += w14; w06 ^= w10; w06 = Integer.rotateLeft(w06, 12);
			w02 += w06; w14 ^= w02; w14 = Integer.rotateLeft(w14,  8);
			w10 += w14; w06 ^= w10; w06 = Integer.rotateLeft(w06,  7);

			w03 += w07; w15 ^= w03; w15 = Integer.rotateLeft(w15, 16);
			w11 += w15; w07 ^= w11; w07 = Integer.rotateLeft(w07, 12);
			w03 += w07; w15 ^= w03; w15 = Integer.rotateLeft(w15,  8);
			w11 += w15; w07 ^= w11; w07 = Integer.rotateLeft(w07,  7);

			// diagonals
			w00 += w05; w15 ^= w00; w15 = Integer.rotateLeft(w15, 16);
			w10 += w15; w05 ^= w10; w05 = Integer.rotateLeft(w05, 12);
			w00 += w05; w15 ^= w00; w15 = Integer.rotateLeft(w15,  8);
			w10 += w15; w05 ^= w10; w05 = Integer.rotateLeft(w05,  7);

			w01 += w06; w12 ^= w01; w12 = Integer.rotateLeft(w12, 16);
			w11 += w12; w06 ^= w11; w06 = Integer.rotateLeft(w06, 12);
			w01 += w06; w12 ^= w01; w12 = Integer.rotateLeft(w12,  8);
			w11 += w12; w06 ^= w11; w06 = Integer.rotateLeft(w06,  7);

			w02 += w07; w13 ^= w02; w13 = Integer.rotateLeft(w13, 16);
			w08 += w13; w07 ^= w08; w07 = Integer.rotateLeft(w07, 12);
			w02 += w07; w13 ^= w02; w13 = Integer.rotateLeft(w13,  8);
			w08 += w13; w07 ^= w08; w07 = Integer.rotateLeft(w07,  7);

			w03 += w04; w14 ^= w03; w14 = Integer.rotateLeft(w14, 16);
			w09 += w14; w04 ^= w09; w04 = Integer.rotateLeft(w04, 12);
			w03 += w04; w14 ^= w03; w14 = Integer.rotateLeft(w14,  8);
			w09 += w14; w04 ^= w09; w04 = Integer.rotateLeft(w04,  7);
		}
		out[0] = w00; out[1] = w01;
		out[2] = w02; out[3] = w03;
		out[4] = w12; out[5] = w13;
		out[6] = w14; out[7] = w15;
	}

	private final int[] getOrDeriveSubKey(final byte[] label, final byte[] nonce) {
		final long lab = Pack.getLE64(label, 0);
		final long n0  = Pack.getLE64(nonce, 0);
		final long n1  = Pack.getLE64(nonce, 8);

		if (c0.valid && c0.lab == lab && c0.n0 == n0 && c0.n1 == n1) return c0.sk;
		if (c1.valid && c1.lab == lab && c1.n0 == n0 && c1.n1 == n1) return c1.sk;

		final SubKeyCache dst = (toggle ^= true) ? c0 : c1;
		deriveSubKey(label, nonce, dst.sk);
		dst.lab = lab; dst.n0 = n0; dst.n1 = n1; dst.valid = true;
		return dst.sk;
	}

	public XChaCha20(byte[] encKey) {
		if (encKey == null) throw new NullPointerException("encKey must not be null");
		if (encKey.length != 32) {
			throw new IllegalArgumentException("invalid encKey length: got " + encKey.length + " bytes; expected 32 (XChaCha20)");
		}
		this.key = new int[8];
		for (int i = 0, w = 0; w < 8; i += 4, w++) {
			this.key[w] = Pack.getLE32(encKey, i);
		}
		Arrays.fill(encKey, (byte) 0); // best-effort wipe of provided buffer
	}

	@Override
	public final int counterStride() {
		return 2; // two 64-byte ChaCha blocks per logical 128-byte block
	}

	@Override
	public final void destroy() {
		Arrays.fill(this.key, 0);
		Arrays.fill(c0.sk, 0);
		Arrays.fill(c1.sk, 0);
		c0.valid = c1.valid = false;
		c0.lab = c0.n0 = c0.n1 = 0L;
		c1.lab = c1.n0 = c1.n1 = 0L;
		toggle = false;
	}

	/**
	 * Fills outWords with 128 keystream bytes (as 16 little-endian 64-bit words).
	 * Generates two consecutive 64-byte ChaCha blocks (ctr, ctr+1) and packs them.
	 */
	@Override
	public final void generateKeystreamBlock(final byte[] label, final byte[] nonce, final long counter, final long[] outWords) {
		// HChaCha20 subkey from cache
		final int[] sk = getOrDeriveSubKey(label, nonce);
		final int s00 = sk[0], s01 = sk[1], s02 = sk[2], s03 = sk[3];
		final int s04 = sk[4], s05 = sk[5], s06 = sk[6], s07 = sk[7];

		// XChaCha20 nonce tail for the ChaCha phase
		final int n14 = Pack.getLE32(nonce, 16);
		final int n15 = Pack.getLE32(nonce, 20);

		// Split 64-bit counter into two 32-bit words and compute (counter+1) with carry
		final int cLo  = (int)(counter & 0xFFFFFFFFL);
		final int cHi  = (int)((counter >>> 32) & 0xFFFFFFFFL);
		final int cLo1 = cLo + 1;
		final int cHi1 = cHi + ((cLo1 == 0) ? 1 : 0);

		// ----- ChaCha block 0 (counter) using w00..w15 -----
		int w00 =  C0; int w01 =  C1; int w02 =  C2; int w03 =  C3;
		int w04 = s00; int w05 = s01; int w06 = s02; int w07 = s03;
		int w08 = s04; int w09 = s05; int w10 = s06; int w11 = s07;
		int w12 = cLo; int w13 = cHi; int w14 = n14; int w15 = n15;

		for (int i = 0; i < 10; i++) {
			// columns
			w00 += w04; w12 ^= w00; w12 = Integer.rotateLeft(w12, 16);
			w08 += w12; w04 ^= w08; w04 = Integer.rotateLeft(w04, 12);
			w00 += w04; w12 ^= w00; w12 = Integer.rotateLeft(w12,  8);
			w08 += w12; w04 ^= w08; w04 = Integer.rotateLeft(w04,  7);

			w01 += w05; w13 ^= w01; w13 = Integer.rotateLeft(w13, 16);
			w09 += w13; w05 ^= w09; w05 = Integer.rotateLeft(w05, 12);
			w01 += w05; w13 ^= w01; w13 = Integer.rotateLeft(w13,  8);
			w09 += w13; w05 ^= w09; w05 = Integer.rotateLeft(w05,  7);

			w02 += w06; w14 ^= w02; w14 = Integer.rotateLeft(w14, 16);
			w10 += w14; w06 ^= w10; w06 = Integer.rotateLeft(w06, 12);
			w02 += w06; w14 ^= w02; w14 = Integer.rotateLeft(w14,  8);
			w10 += w14; w06 ^= w10; w06 = Integer.rotateLeft(w06,  7);

			w03 += w07; w15 ^= w03; w15 = Integer.rotateLeft(w15, 16);
			w11 += w15; w07 ^= w11; w07 = Integer.rotateLeft(w07, 12);
			w03 += w07; w15 ^= w03; w15 = Integer.rotateLeft(w15,  8);
			w11 += w15; w07 ^= w11; w07 = Integer.rotateLeft(w07,  7);

			// diagonals
			w00 += w05; w15 ^= w00; w15 = Integer.rotateLeft(w15, 16);
			w10 += w15; w05 ^= w10; w05 = Integer.rotateLeft(w05, 12);
			w00 += w05; w15 ^= w00; w15 = Integer.rotateLeft(w15,  8);
			w10 += w15; w05 ^= w10; w05 = Integer.rotateLeft(w05,  7);

			w01 += w06; w12 ^= w01; w12 = Integer.rotateLeft(w12, 16);
			w11 += w12; w06 ^= w11; w06 = Integer.rotateLeft(w06, 12);
			w01 += w06; w12 ^= w01; w12 = Integer.rotateLeft(w12,  8);
			w11 += w12; w06 ^= w11; w06 = Integer.rotateLeft(w06,  7);

			w02 += w07; w13 ^= w02; w13 = Integer.rotateLeft(w13, 16);
			w08 += w13; w07 ^= w08; w07 = Integer.rotateLeft(w07, 12);
			w02 += w07; w13 ^= w02; w13 = Integer.rotateLeft(w13,  8);
			w08 += w13; w07 ^= w08; w07 = Integer.rotateLeft(w07,  7);

			w03 += w04; w14 ^= w03; w14 = Integer.rotateLeft(w14, 16);
			w09 += w14; w04 ^= w09; w04 = Integer.rotateLeft(w04, 12);
			w03 += w04; w14 ^= w03; w14 = Integer.rotateLeft(w14,  8);
			w09 += w14; w04 ^= w09; w04 = Integer.rotateLeft(w04,  7);
		}

		// feed-forward without snapshots: re-add constants, subkey, counter, and nonce
		outWords[0] = (( w00 +  C0) & 0xFFFFFFFFL) | (((w01 +  C1) & 0xFFFFFFFFL) << 32);
		outWords[1] = (( w02 +  C2) & 0xFFFFFFFFL) | (((w03 +  C3) & 0xFFFFFFFFL) << 32);
		outWords[2] = (( w04 + s00) & 0xFFFFFFFFL) | (((w05 + s01) & 0xFFFFFFFFL) << 32);
		outWords[3] = (( w06 + s02) & 0xFFFFFFFFL) | (((w07 + s03) & 0xFFFFFFFFL) << 32);
		outWords[4] = (( w08 + s04) & 0xFFFFFFFFL) | (((w09 + s05) & 0xFFFFFFFFL) << 32);
		outWords[5] = (( w10 + s06) & 0xFFFFFFFFL) | (((w11 + s07) & 0xFFFFFFFFL) << 32);
		outWords[6] = (( w12 + cLo) & 0xFFFFFFFFL) | (((w13 + cHi) & 0xFFFFFFFFL) << 32);
		outWords[7] = (( w14 + n14) & 0xFFFFFFFFL) | (((w15 + n15) & 0xFFFFFFFFL) << 32);

		// ----- ChaCha block 1 (counter+1) reusing w00..w15 -----
		w00 =   C0; w01 =   C1; w02 =  C2; w03 =  C3;
		w04 =  s00; w05 =  s01; w06 = s02; w07 = s03;
		w08 =  s04; w09 =  s05; w10 = s06; w11 = s07;
		w12 = cLo1; w13 = cHi1; w14 = n14; w15 = n15;

		for (int i = 0; i < 10; i++) {
			// columns
			w00 += w04; w12 ^= w00; w12 = Integer.rotateLeft(w12, 16);
			w08 += w12; w04 ^= w08; w04 = Integer.rotateLeft(w04, 12);
			w00 += w04; w12 ^= w00; w12 = Integer.rotateLeft(w12,  8);
			w08 += w12; w04 ^= w08; w04 = Integer.rotateLeft(w04,  7);

			w01 += w05; w13 ^= w01; w13 = Integer.rotateLeft(w13, 16);
			w09 += w13; w05 ^= w09; w05 = Integer.rotateLeft(w05, 12);
			w01 += w05; w13 ^= w01; w13 = Integer.rotateLeft(w13,  8);
			w09 += w13; w05 ^= w09; w05 = Integer.rotateLeft(w05,  7);

			w02 += w06; w14 ^= w02; w14 = Integer.rotateLeft(w14, 16);
			w10 += w14; w06 ^= w10; w06 = Integer.rotateLeft(w06, 12);
			w02 += w06; w14 ^= w02; w14 = Integer.rotateLeft(w14,  8);
			w10 += w14; w06 ^= w10; w06 = Integer.rotateLeft(w06,  7);

			w03 += w07; w15 ^= w03; w15 = Integer.rotateLeft(w15, 16);
			w11 += w15; w07 ^= w11; w07 = Integer.rotateLeft(w07, 12);
			w03 += w07; w15 ^= w03; w15 = Integer.rotateLeft(w15,  8);
			w11 += w15; w07 ^= w11; w07 = Integer.rotateLeft(w07,  7);

			// diagonals
			w00 += w05; w15 ^= w00; w15 = Integer.rotateLeft(w15, 16);
			w10 += w15; w05 ^= w10; w05 = Integer.rotateLeft(w05, 12);
			w00 += w05; w15 ^= w00; w15 = Integer.rotateLeft(w15,  8);
			w10 += w15; w05 ^= w10; w05 = Integer.rotateLeft(w05,  7);

			w01 += w06; w12 ^= w01; w12 = Integer.rotateLeft(w12, 16);
			w11 += w12; w06 ^= w11; w06 = Integer.rotateLeft(w06, 12);
			w01 += w06; w12 ^= w01; w12 = Integer.rotateLeft(w12,  8);
			w11 += w12; w06 ^= w11; w06 = Integer.rotateLeft(w06,  7);

			w02 += w07; w13 ^= w02; w13 = Integer.rotateLeft(w13, 16);
			w08 += w13; w07 ^= w08; w07 = Integer.rotateLeft(w07, 12);
			w02 += w07; w13 ^= w02; w13 = Integer.rotateLeft(w13,  8);
			w08 += w13; w07 ^= w08; w07 = Integer.rotateLeft(w07,  7);

			w03 += w04; w14 ^= w03; w14 = Integer.rotateLeft(w14, 16);
			w09 += w14; w04 ^= w09; w04 = Integer.rotateLeft(w04, 12);
			w03 += w04; w14 ^= w03; w14 = Integer.rotateLeft(w14,  8);
			w09 += w14; w04 ^= w09; w04 = Integer.rotateLeft(w04,  7);
		}

		outWords[ 8] = (( w00 +  C0) & 0xFFFFFFFFL) | (((w01 +  C1) & 0xFFFFFFFFL) << 32);
		outWords[ 9] = (( w02 +  C2) & 0xFFFFFFFFL) | (((w03 +  C3) & 0xFFFFFFFFL) << 32);
		outWords[10] = (( w04 + s00) & 0xFFFFFFFFL) | (((w05 + s01) & 0xFFFFFFFFL) << 32);
		outWords[11] = (( w06 + s02) & 0xFFFFFFFFL) | (((w07 + s03) & 0xFFFFFFFFL) << 32);
		outWords[12] = (( w08 + s04) & 0xFFFFFFFFL) | (((w09 + s05) & 0xFFFFFFFFL) << 32);
		outWords[13] = (( w10 + s06) & 0xFFFFFFFFL) | (((w11 + s07) & 0xFFFFFFFFL) << 32);
		outWords[14] = (( w12 +cLo1) & 0xFFFFFFFFL) | (((w13 +cHi1) & 0xFFFFFFFFL) << 32);
		outWords[15] = (( w14 + n14) & 0xFFFFFFFFL) | (((w15 + n15) & 0xFFFFFFFFL) << 32);
	}

	@Override
	public final void generateKeystreamBlock(final byte[] label, final byte[] nonce, final long counter, final byte[] out, final int outOff, final long[] ks) {
		generateKeystreamBlock(label, nonce, counter, ks);
		Pack.putLE64(out, outOff      , ks[ 0]);
		Pack.putLE64(out, outOff +   8, ks[ 1]);
		Pack.putLE64(out, outOff +  16, ks[ 2]);
		Pack.putLE64(out, outOff +  24, ks[ 3]);
		Pack.putLE64(out, outOff +  32, ks[ 4]);
		Pack.putLE64(out, outOff +  40, ks[ 5]);
		Pack.putLE64(out, outOff +  48, ks[ 6]);
		Pack.putLE64(out, outOff +  56, ks[ 7]);
		Pack.putLE64(out, outOff +  64, ks[ 8]);
		Pack.putLE64(out, outOff +  72, ks[ 9]);
		Pack.putLE64(out, outOff +  80, ks[10]);
		Pack.putLE64(out, outOff +  88, ks[11]);
		Pack.putLE64(out, outOff +  96, ks[12]);
		Pack.putLE64(out, outOff + 104, ks[13]);
		Pack.putLE64(out, outOff + 112, ks[14]);
		Pack.putLE64(out, outOff + 120, ks[15]);
	}
}