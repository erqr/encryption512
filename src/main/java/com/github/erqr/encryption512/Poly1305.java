/*
 * SPDX-License-Identifier: MIT
 *
 * This file includes code derived from the Bouncy Castle Java Distribution (MIT):
 *   Repository (mirror): https://github.com/bcgit/bc-java/tree/main
 *   Original path: core/src/main/java/org/bouncycastle/crypto/macs/Poly1305.java
 *   Upstream license: see LICENSES/BouncyCastle.md
 *
 * Modifications for FileCryptor:
 *   - Repackaged to: com.github.erqr.encryption512
 *   - Standalone adaptation (removed external BC API/provider dependencies)
 *   - Simplified/adjusted API: init(byte[32]), update(...), doFinal(...)
 *   - Minor cleanup and helper inlining; preserved algorithm semantics
 *   - Erival Queiroz, 2025
 *
 * Project-level license: MIT (see LICENSE). Third-party notices: THIRD_PARTY_LICENSES.md
 */
package com.github.erqr.encryption512;

public class Poly1305 {
	private static final int BLOCK_SIZE = 16;

	private final byte[] singleByte = new byte[1];

	// Initialized state
	/** Polynomial key */
	private int r0, r1, r2, r3, r4;

	/** Precomputed 5 * r[1..4] */
	private int s1, s2, s3, s4;

	/** Encrypted nonce */
	private int k0, k1, k2, k3;

	// Accumulator state
	/** Current buffered input block */
	private final byte[] currentBlock = new byte[BLOCK_SIZE];

	/** Current offset in the input buffer */
	private int currentBlockOffset = 0;

	/** Polynomial accumulator */
	private int h0, h1, h2, h3, h4;

	/**
	 * Constructs a Poly1305 MAC
	 */
	public Poly1305() {
	}

	/**
	 * Initializes the Poly1305 MAC
	 *
	 * @param key 32-byte (256-bit) key
	 */
	public void init(byte[] key) {
		if (key == null || key.length != 32) {
			throw new IllegalArgumentException("Poly1305 requires a 256-bit (32-byte) key.");
		}

		setKey(key);
		reset();
	}

	private void setKey(final byte[] key) {
		// Extract the r portion of the key (and apply clamping)
		int t0 = littleEndianToInt(key, 0);
		int t1 = littleEndianToInt(key, 4);
		int t2 = littleEndianToInt(key, 8);
		int t3 = littleEndianToInt(key, 12);

		// Masks implicitly perform key clamping
		r0 = t0 & 0x03FFFFFF;
		r1 = ((t0 >>> 26) | (t1 << 6)) & 0x03FFFF03;
		r2 = ((t1 >>> 20) | (t2 << 12)) & 0x03FFC0FF;
		r3 = ((t2 >>> 14) | (t3 << 18)) & 0x03F03FFF;
		r4 = (t3 >>> 8) & 0x000FFFFF;

		// Precompute multipliers
		s1 = r1 * 5;
		s2 = r2 * 5;
		s3 = r3 * 5;
		s4 = r4 * 5;

		// Second half of the key is used as k
		k0 = littleEndianToInt(key, 16);
		k1 = littleEndianToInt(key, 20);
		k2 = littleEndianToInt(key, 24);
		k3 = littleEndianToInt(key, 28);
	}

	public String getAlgorithmName() {
		return "Poly1305";
	}

	public int getMacSize() {
		return BLOCK_SIZE;
	}

	public void update(final byte in) {
		singleByte[0] = in;
		update(singleByte, 0, 1);
	}

	public void update(final byte[] in, final int inOff, final int len) {
		if (in == null) {
			throw new IllegalArgumentException("Input array cannot be null");
		}

		int copied = 0;
		while (len > copied)
		{
			if (currentBlockOffset == BLOCK_SIZE)
			{
				processBlock();
				currentBlockOffset = 0;
			}

			int toCopy = Math.min((len - copied), BLOCK_SIZE - currentBlockOffset);
			System.arraycopy(in, copied + inOff, currentBlock, currentBlockOffset, toCopy);
			copied += toCopy;
			currentBlockOffset += toCopy;
		}
	}

	private void processBlock()
	{
		if (currentBlockOffset < BLOCK_SIZE)
		{
			currentBlock[currentBlockOffset] = 1;
			for (int i = currentBlockOffset + 1; i < BLOCK_SIZE; i++)
			{
				currentBlock[i] = 0;
			}
		}

		final long t0 = 0xffffffffL & littleEndianToInt(currentBlock, 0);
		final long t1 = 0xffffffffL & littleEndianToInt(currentBlock, 4);
		final long t2 = 0xffffffffL & littleEndianToInt(currentBlock, 8);
		final long t3 = 0xffffffffL & littleEndianToInt(currentBlock, 12);

		h0 += t0 & 0x3ffffff;
		h1 += (((t1 << 32) | t0) >>> 26) & 0x3ffffff;
		h2 += (((t2 << 32) | t1) >>> 20) & 0x3ffffff;
		h3 += (((t3 << 32) | t2) >>> 14) & 0x3ffffff;
		h4 += (t3 >>> 8);

		if (currentBlockOffset == BLOCK_SIZE)
		{
			h4 += (1 << 24);
		}

		long tp0 = mul32x32_64(h0,r0) + mul32x32_64(h1,s4) + mul32x32_64(h2,s3) + mul32x32_64(h3,s2) + mul32x32_64(h4,s1);
		long tp1 = mul32x32_64(h0,r1) + mul32x32_64(h1,r0) + mul32x32_64(h2,s4) + mul32x32_64(h3,s3) + mul32x32_64(h4,s2);
		long tp2 = mul32x32_64(h0,r2) + mul32x32_64(h1,r1) + mul32x32_64(h2,r0) + mul32x32_64(h3,s4) + mul32x32_64(h4,s3);
		long tp3 = mul32x32_64(h0,r3) + mul32x32_64(h1,r2) + mul32x32_64(h2,r1) + mul32x32_64(h3,r0) + mul32x32_64(h4,s4);
		long tp4 = mul32x32_64(h0,r4) + mul32x32_64(h1,r3) + mul32x32_64(h2,r2) + mul32x32_64(h3,r1) + mul32x32_64(h4,r0);

		h0 = (int)tp0 & 0x3ffffff; tp1 += (tp0 >>> 26);
		h1 = (int)tp1 & 0x3ffffff; tp2 += (tp1 >>> 26);
		h2 = (int)tp2 & 0x3ffffff; tp3 += (tp2 >>> 26);
		h3 = (int)tp3 & 0x3ffffff; tp4 += (tp3 >>> 26);
		h4 = (int)tp4 & 0x3ffffff;
		h0 += (int)(tp4 >>> 26) * 5;
		h1 += (h0 >>> 26); h0 &= 0x3ffffff;
	}

	public byte[] doFinal() {
		byte[] out = new byte[BLOCK_SIZE];
		doFinal(out, 0);
		return out;
	}

	public int doFinal(final byte[] out, final int outOff) {
		if (out == null || outOff + BLOCK_SIZE > out.length) {
			throw new IllegalArgumentException("Output buffer is too small");
		}

		if (currentBlockOffset > 0)
		{
			// Process padded final block
			processBlock();
		}

		h1 += (h0 >>> 26); h0 &= 0x3ffffff;
		h2 += (h1 >>> 26); h1 &= 0x3ffffff;
		h3 += (h2 >>> 26); h2 &= 0x3ffffff;
		h4 += (h3 >>> 26); h3 &= 0x3ffffff;
		h0 += (h4 >>> 26) * 5; h4 &= 0x3ffffff;
		h1 += (h0 >>> 26); h0 &= 0x3ffffff;

		int g0, g1, g2, g3, g4, b;
		g0 = h0 + 5; b = g0 >>> 26; g0 &= 0x3ffffff;
		g1 = h1 + b; b = g1 >>> 26; g1 &= 0x3ffffff;
		g2 = h2 + b; b = g2 >>> 26; g2 &= 0x3ffffff;
		g3 = h3 + b; b = g3 >>> 26; g3 &= 0x3ffffff;
		g4 = h4 + b - (1 << 26);

		b = (g4 >>> 31) - 1;
		int nb = ~b;
		h0 = (h0 & nb) | (g0 & b);
		h1 = (h1 & nb) | (g1 & b);
		h2 = (h2 & nb) | (g2 & b);
		h3 = (h3 & nb) | (g3 & b);
		h4 = (h4 & nb) | (g4 & b);

		long f0, f1, f2, f3;
		f0 = (((h0       ) | (h1 << 26)) & 0xffffffffl) + (0xffffffffL & k0);
		f1 = (((h1 >>> 6 ) | (h2 << 20)) & 0xffffffffl) + (0xffffffffL & k1);
		f2 = (((h2 >>> 12) | (h3 << 14)) & 0xffffffffl) + (0xffffffffL & k2);
		f3 = (((h3 >>> 18) | (h4 << 8 )) & 0xffffffffl) + (0xffffffffL & k3);

		intToLittleEndian((int)f0, out, outOff);
		f1 += (f0 >>> 32);
		intToLittleEndian((int)f1, out, outOff + 4);
		f2 += (f1 >>> 32);
		intToLittleEndian((int)f2, out, outOff + 8);
		f3 += (f2 >>> 32);
		intToLittleEndian((int)f3, out, outOff + 12);

		reset();
		return BLOCK_SIZE;
	}

	public void reset() {
		currentBlockOffset = 0;
		h0 = h1 = h2 = h3 = h4 = 0;
	}

	// Helper methods for byte conversions
	private static int littleEndianToInt(byte[] bs, int off) {
		return (bs[off] & 0xff) |
			((bs[off + 1] & 0xff) << 8) |
			((bs[off + 2] & 0xff) << 16) |
			((bs[off + 3] & 0xff) << 24);
	}

	private static void intToLittleEndian(int n, byte[] bs, int off) {
		bs[off] = (byte) n;
		bs[off + 1] = (byte) (n >>> 8);
		bs[off + 2] = (byte) (n >>> 16);
		bs[off + 3] = (byte) (n >>> 24);
	}

	private static long mul32x32_64(int i1, int i2) {
		return (i1 & 0xFFFFFFFFL) * (i2 & 0xFFFFFFFFL);
	}
}