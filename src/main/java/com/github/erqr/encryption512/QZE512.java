package com.github.erqr.encryption512;

import java.util.Arrays;

public final class QZE512 implements StreamCipher {

	private final long[] key;   // Key material.
	private final long[] state; // Working state.

	public QZE512(byte[] encKey) {
		if (encKey == null) {
			throw new NullPointerException("encKey must not be null");
		}
		if (encKey.length != 64) {
			throw new IllegalArgumentException("invalid encKey length: got " + encKey.length + " bytes; expected 64 (QZE512)");
		}
		this.state = new long[16];
		this.key   = new long[ 8];
		for (int i = 0, w = 0; i < 64; i += 8, w++) {
			this.key[w] = Pack.getLE64(encKey, i);
		}
		Arrays.fill(encKey, (byte) 0); // best-effort wipe of provided buffer
	}

	@Override
	public int counterStride() {
		return 1;
	}

	@Override
	public void destroy()
	{
		Arrays.fill(key,   0L);
		Arrays.fill(state, 0L);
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

	@Override
	public final void generateKeystreamBlock(final byte[] label, final byte[] nonce, final long counter, final long[] out) {
		final long[] w = this.state;
		final long[] k = this.key;

		// Seed w00..w02 with SHA-512 IV words H0..H2.
		w[0] = 0x6A09E667F3BCC908L;
		w[1] = 0xBB67AE8584CAA73BL;
		w[2] = 0x3C6EF372FE94F82BL;

		// key material: 8x64-bit words -> w03..w10.
		w[3] = k[0]; w[ 4] = k[1];
		w[5] = k[2]; w[ 6] = k[3];
		w[7] = k[4]; w[ 8] = k[5];
		w[9] = k[6]; w[10] = k[7];

		// Label: 8 bytes -> one 64-bit little-endian word.
		w[11] = Pack.getLE64(label,  0);
		// Nonce (part 0): bytes 0..7.
		w[12] = Pack.getLE64(nonce,  0);
		// Nonce (part 1): bytes 8..15.
		w[13] = Pack.getLE64(nonce,  8);
		// Nonce (part 2): bytes 16..23.
		w[14] = Pack.getLE64(nonce, 16);
		// Counter: 64-bit block counter.
		w[15] = counter;

		// Feed-forward (whitening) snapshot.
		final long x00 = w[ 0]; final long x01 = w[ 1];
		final long x02 = w[ 2]; final long x03 = w[ 3];
		final long x04 = w[ 4]; final long x05 = w[ 5];
		final long x06 = w[ 6]; final long x07 = w[ 7];
		final long x08 = w[ 8]; final long x09 = w[ 9];
		final long x10 = w[10]; final long x11 = w[11];
		final long x12 = w[12]; final long x13 = w[13];
		final long x14 = w[14]; final long x15 = w[15];

		// Default rounds (6).
		round0();
		round1();
		round2();
		round3();
		round4();
		round5();

		// Feed-forward.
		out[ 0] = x00 + w[ 0];
		out[ 1] = x01 + w[ 1];
		out[ 2] = x02 + w[ 2];
		out[ 3] = x03 + w[ 3];
		out[ 4] = x04 + w[ 4];
		out[ 5] = x05 + w[ 5];
		out[ 6] = x06 + w[ 6];
		out[ 7] = x07 + w[ 7];
		out[ 8] = x08 + w[ 8];
		out[ 9] = x09 + w[ 9];
		out[10] = x10 + w[10];
		out[11] = x11 + w[11];
		out[12] = x12 + w[12];
		out[13] = x13 + w[13];
		out[14] = x14 + w[14];
		out[15] = x15 + w[15];
	}

	private final void round0() {
		final L4 T = new L4();
		final long[] w = this.state;
		// G (columns)
		// G(0,4,8,12)
		w[ 0] += w[ 4] + C000; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 32);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 0] += w[ 4] + C001; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 16);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 63);
		// G(1,5,9,13)
		w[ 1] += w[ 5] + C002; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 32);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 1] += w[ 5] + C003; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 16);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(2,6,10,14)
		w[ 2] += w[ 6] + C004; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 32);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 2] += w[ 6] + C005; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 16);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(3,7,11,15)
		w[ 3] += w[ 7] + C006; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 32);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 3] += w[ 7] + C007; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 16);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 63);
		// S0 on [w00..w03], doped with [w15,w14,w13,w12]
		long a = w[ 0] + w[15] + C016;
		long b = w[ 1] + w[14] + C017;
		long c = w[ 2] + w[13] + C018;
		long d = w[ 3] + w[12] + C019;
		// Serpent S0
		long t1 = a ^ d;
		long t2 = c ^ t1;
		long t3 = b ^ t2;
		long h = (a & d) ^ t3;
		long t4 = a ^ (b & t1);
		long g = t3 ^ (c | t4);
		long t5 = t2 ^ t4;
		t5 = h & t5;
		long f = ~(t2 ^ t5);
		long e = ~(t4 ^ t5);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[0] ^= T.e; w[1] ^= T.f; w[2] ^= T.g; w[3] ^= T.h;
		// S1 on [w4..w7], doped with [w11,w10,w9,w8]
		a = w[ 4] + w[11] + C020;
		b = w[ 5] + w[10] + C021;
		c = w[ 6] + w[ 9] + C022;
		d = w[ 7] + w[ 8] + C023;
		// Serpent S1
		t1 = b ^ (~a);
		t2 = c ^ (a | t1);
		g = d ^ t2;
		t3 = b ^ (d | t1);
		t4 = t1 ^ g;
		h = t4 ^ (t2 & t3);
		t5 = t2 ^ t3;
		f = h ^ t5;
		e = t2 ^ (t4 & t5);
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[4] ^= T.e; w[5] ^= T.f; w[6] ^= T.g; w[7] ^= T.h;
		// S2 on [w8..w11], doped with [w7,w6,w5,w4]
		a = w[ 8] + w[ 7] + C024;
		b = w[ 9] + w[ 6] + C025;
		c = w[10] + w[ 5] + C026;
		d = w[11] + w[ 4] + C027;
		// Serpent S2
		t1 = ~a;
		t2 = b ^ d;
		e = t2 ^ (c & t1);
		t3 = c ^ t1;
		t4 = b & (c ^ e);
		h = t3 ^ t4;
		t5 = d | t4;
		long t6 = e | t3;
		g = a ^ (t5 & t6);
		f = (t2 ^ h) ^ (g ^ (d | t1));
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[8] ^= T.e; w[9] ^= T.f; w[10] ^= T.g; w[11] ^= T.h;
		// S3 on [w12..w15], doped with [w3,w2,w1,w0]
		a = w[12] + w[ 3] + C028;
		b = w[13] + w[ 2] + C029;
		c = w[14] + w[ 1] + C030;
		d = w[15] + w[ 0] + C031;
		// Serpent S3
		t1 = a ^ b;
		t2 = a & c;
		t3 = a | d;
		t4 = c ^ d;
		t5 = t2 | (t1 & t3);
		g = t4 ^ t5;
		t6 = t5 ^ (b ^ t3);
		e = t1 ^ (t4 & t6);
		t2 = g & e;
		f = t6 ^ t2;
		h = (b | d) ^ (t4 ^ t2);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		// Mix post-S-layer
		w[12] ^= T.e; w[13] ^= T.f; w[14] ^= T.g; w[15] ^= T.h;
		// G (diagonals)
		// G(0,5,10,15)
		w[ 0] += w[ 5] + C008; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 32);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 0] += w[ 5] + C009; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 16);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(1,6,11,12)
		w[ 1] += w[ 6] + C010; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 32);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 1] += w[ 6] + C011; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 16);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(2,7,8,13)
		w[ 2] += w[ 7] + C012; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 32);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 2] += w[ 7] + C013; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 16);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 63);
		// G(3,4,9,14)
		w[ 3] += w[ 4] + C014; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 32);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 3] += w[ 4] + C015; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 16);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 63);
	}

	private final void round1() {
		final L4 T = new L4();
		final long[] w = this.state;
		// G (columns)
		// G(0,4,8,12)
		w[ 0] += w[ 4] + C032; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 32);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 0] += w[ 4] + C033; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 16);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 63);
		// G(1,5,9,13)
		w[ 1] += w[ 5] + C034; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 32);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 1] += w[ 5] + C035; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 16);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(2,6,10,14)
		w[ 2] += w[ 6] + C036; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 32);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 2] += w[ 6] + C037; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 16);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(3,7,11,15)
		w[ 3] += w[ 7] + C038; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 32);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 3] += w[ 7] + C039; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 16);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 63);
		// S4 on [w00..w03], doped with [w10,w15,w5,w12]
		long a = w[ 0] + w[10] + C048;
		long b = w[ 1] + w[15] + C049;
		long c = w[ 2] + w[ 5] + C050;
		long d = w[ 3] + w[12] + C051;
		// Serpent S4
		long t1 = a ^ d;
		long t2 = c ^ (d & t1);
		long h = t1 ^ (b | t2);
		long t3 = ~b;
		long e = t2 ^ (t1 | t3);
		long t4 = t1 ^ t3;
		long t5 = b | t2;
		long g = (a & e) ^ (t5 & t4);
		long f = (a ^ t2) ^ (t4 & g);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 0] += T.e; w[ 1] += T.f; w[ 2] += T.g; w[ 3] += T.h;
		// S5 on [w4..w7], doped with [w14,w11,w2,w9]
		a = w[ 4] + w[14] + C052;
		b = w[ 5] + w[11] + C053;
		c = w[ 6] + w[ 2] + C054;
		d = w[ 7] + w[ 9] + C055;
		// Serpent S5
		t1 = ~a;
		t2 = a ^ b;
		t3 = a ^ d;
		t4 = c ^ t1;
		e = t4 ^ (t2 | t3);
		t5 = d & e;
		f = t5 ^ (t2 ^ e);
		long t6 = t1 | e;
		t6 = t3 ^ t6;
		g = (t2 | t5) ^ t6;
		h = (b ^ t5) ^ (f & t6);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 4] += T.e; w[ 5] += T.f; w[ 6] += T.g; w[ 7] += T.h;
		// S6 on [w8..w11], doped with [w3,w0,w13,w6]
		a = w[ 8] + w[ 3] + C056;
		b = w[ 9] + w[ 0] + C057;
		c = w[10] + w[13] + C058;
		d = w[11] + w[ 6] + C059;
		// Serpent S6
		t1 = ~a;
		t2 = a ^ d;
		t3 = b ^ t2;
		t4 = c ^ (t1 | t2);
		f = b ^ t4;
		t5 = d ^ (t2 | f);
		t6 = t4 & t5;
		g = t3 ^ t6;
		t6 = t4 ^ t5;
		e = g ^ t6;
		h = (~t4) ^ (t3 & t6);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 8] += T.e; w[ 9] += T.f; w[10] += T.g; w[11] += T.h;
		// S7 on [w12..w15], doped with [w7,w4,w1,w8]
		a = w[12] + w[ 7] + C060;
		b = w[13] + w[ 4] + C061;
		c = w[14] + w[ 1] + C062;
		d = w[15] + w[ 8] + C063;
		// Serpent S7
		t1 = b ^ c;
		t2 = d ^ (c & t1);
		t3 = a ^ t2;
		t4 = d | t1;
		f = b ^ (t3 & t4);
		t5 = a & t3;
		h = t1 ^ t5;
		t6 = t3 ^ (t2 | f);
		g = t2 ^ (h & t6);
		e = (~t6) ^ (h & g);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		// Mix post-S-layer
		w[12] += T.e; w[13] += T.f; w[14] += T.g; w[15] += T.h;
		// G (diagonals)
		// G(0,5,10,15)
		w[ 0] += w[ 5] + C040; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 32);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 0] += w[ 5] + C041; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 16);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(1,6,11,12)
		w[ 1] += w[ 6] + C042; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 32);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 1] += w[ 6] + C043; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 16);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(2,7,8,13)
		w[ 2] += w[ 7] + C044; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 32);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 2] += w[ 7] + C045; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 16);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 63);
		// G(3,4,9,14)
		w[ 3] += w[ 4] + C046; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 32);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 3] += w[ 4] + C047; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 16);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 63);
	}

	private final void round2() {
		final L4 T = new L4();
		final long[] w = this.state;
		// G (columns)
		// G(0,4,8,12)
		w[ 0] += w[ 4] + C064; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 32);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 0] += w[ 4] + C065; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 16);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 63);
		// G(1,5,9,13)
		w[ 1] += w[ 5] + C066; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 32);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 1] += w[ 5] + C067; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 16);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(2,6,10,14)
		w[ 2] += w[ 6] + C068; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 32);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 2] += w[ 6] + C069; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 16);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(3,7,11,15)
		w[ 3] += w[ 7] + C070; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 32);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 3] += w[ 7] + C071; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 16);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 63);
		// S0 on [w00..w03], doped with [w15,w14,w13,w12]
		long a = w[ 0] + w[15] + C080;
		long b = w[ 1] + w[14] + C081;
		long c = w[ 2] + w[13] + C082;
		long d = w[ 3] + w[12] + C083;
		// Serpent S0
		// 3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12
		long t1 = a ^ d;
		long t2 = c ^ t1;
		long t3 = b ^ t2;
		long h = (a & d) ^ t3;
		long t4 = a ^ (b & t1);
		long g = t3 ^ (c | t4);
		long t5 = t2 ^ t4;
		t5 = h & t5;
		long f = ~(t2 ^ t5);
		long e = ~(t4 ^ t5);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 0] ^= T.e; w[ 1] ^= T.f; w[ 2] ^= T.g; w[ 3] ^= T.h;
		// S1 on [w4..w7], doped with [w11,w10,w9,w8]
		a = w[ 4] + w[11] + C084;
		b = w[ 5] + w[10] + C085;
		c = w[ 6] + w[ 9] + C086;
		d = w[ 7] + w[ 8] + C087;
		// Serpent S1
		t1 = b ^ (~a);
		t2 = c ^ (a | t1);
		g = d ^ t2;
		t3 = b ^ (d | t1);
		t4 = t1 ^ g;
		h = t4 ^ (t2 & t3);
		t5 = t2 ^ t3;
		f = h ^ t5;
		e = t2 ^ (t4 & t5);
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 4] ^= T.e; w[ 5] ^= T.f; w[ 6] ^= T.g; w[ 7] ^= T.h;
		// S2 on [w8..w11], doped with [w7,w6,w5,w4]
		a = w[ 8] + w[ 7] + C088;
		b = w[ 9] + w[ 6] + C089;
		c = w[10] + w[ 5] + C090;
		d = w[11] + w[ 4] + C091;
		// Serpent S2
		t1 = ~a;
		t2 = b ^ d;
		e = t2 ^ (c & t1);
		t3 = c ^ t1;
		t4 = b & (c ^ e);
		h = t3 ^ t4;
		t5 = d | t4;
		long t6 = e | t3;
		g = a ^ (t5 & t6);
		f = (t2 ^ h) ^ (g ^ (d | t1));
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 8] ^= T.e; w[ 9] ^= T.f; w[10] ^= T.g; w[11] ^= T.h;
		// S3 on [w12..w15], doped with [w3,w2,w1,w0]
		a = w[12] + w[ 3] + C092;
		b = w[13] + w[ 2] + C093;
		c = w[14] + w[ 1] + C094;
		d = w[15] + w[ 0] + C095;
		// Serpent S3
		t1 = a ^ b;
		t2 = a & c;
		t3 = a | d;
		t4 = c ^ d;
		t5 = t2 | (t1 & t3);
		g = t4 ^ t5;
		t6 = t5 ^ (b ^ t3);
		e = t1 ^ (t4 & t6);
		t2 = g & e;
		f = t6 ^ t2;
		h = (b | d) ^ (t4 ^ t2);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		// Mix post-S-layer
		w[12] ^= T.e; w[13] ^= T.f; w[14] ^= T.g; w[15] ^= T.h;
		// G (diagonals)
		// G(0,5,10,15)
		w[ 0] += w[ 5] + C072; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 32);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 0] += w[ 5] + C073; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 16);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(1,6,11,12)
		w[ 1] += w[ 6] + C074; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 32);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 1] += w[ 6] + C075; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 16);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(2,7,8,13)
		w[ 2] += w[ 7] + C076; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 32);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 2] += w[ 7] + C077; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 16);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 63);
		// G(3,4,9,14)
		w[ 3] += w[ 4] + C078; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 32);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 3] += w[ 4] + C079; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 16);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 63);
	}

	private final void round3() {
		final L4 T = new L4();
		final long[] w = this.state;
		// G (columns)
		// G(0,4,8,12)
		w[ 0] += w[ 4] + C096; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 32);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 0] += w[ 4] + C097; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 16);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 63);
		// G(1,5,9,13)
		w[ 1] += w[ 5] + C098; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 32);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 1] += w[ 5] + C099; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 16);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(2,6,10,14)
		w[ 2] += w[ 6] + C100; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 32);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 2] += w[ 6] + C101; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 16);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(3,7,11,15)
		w[ 3] += w[ 7] + C102; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 32);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 3] += w[ 7] + C103; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 16);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 63);
		// S4 on [w00..w03], doped with [w10,w15,w5,w12]
		long a = w[ 0] + w[10] + C112;
		long b = w[ 1] + w[15] + C113;
		long c = w[ 2] + w[ 5] + C114;
		long d = w[ 3] + w[12] + C115;
		// Serpent S4
		long t1 = a ^ d;
		long t2 = c ^ (d & t1);
		long h = t1 ^ (b | t2);
		long t3 = ~b;
		long e = t2 ^ (t1 | t3);
		long t4 = t1 ^ t3;
		long t5 = b | t2;
		long g = (a & e) ^ (t5 & t4);
		long f = (a ^ t2) ^ (t4 & g);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 0] += T.e; w[ 1] += T.f; w[ 2] += T.g; w[ 3] += T.h;
		// S5 on [w4..w7], doped with [w14,w11,w2,w9]
		a = w[ 4] + w[14] + C116;
		b = w[ 5] + w[11] + C117;
		c = w[ 6] + w[ 2] + C118;
		d = w[ 7] + w[ 9] + C119;
		// Serpent S5
		t1 = ~a;
		t2 = a ^ b;
		t3 = a ^ d;
		t4 = c ^ t1;
		e = t4 ^ (t2 | t3);
		t5 = d & e;
		f = t5 ^ (t2 ^ e);
		long t6 = t1 | e;
		t6 = t3 ^ t6;
		g = (t2 | t5) ^ t6;
		h = (b ^ t5) ^ (f & t6);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 4] += T.e; w[ 5] += T.f; w[ 6] += T.g; w[ 7] += T.h;
		// S6 on [w8..w11], doped with [w3,w0,w13,w6]
		a = w[ 8] + w[ 3] + C120;
		b = w[ 9] + w[ 0] + C121;
		c = w[10] + w[13] + C122;
		d = w[11] + w[ 6] + C123;
		// Serpent S6
		t1 = ~a;
		t2 = a ^ d;
		t3 = b ^ t2;
		t4 = c ^ (t1 | t2);
		f = b ^ t4;
		t5 = d ^ (t2 | f);
		t6 = t4 & t5;
		g = t3 ^ t6;
		t6 = t4 ^ t5;
		e = g ^ t6;
		h = (~t4) ^ (t3 & t6);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 8] += T.e; w[ 9] += T.f; w[10] += T.g; w[11] += T.h;
		// S7 on [w12..w15], doped with [w7,w4,w1,w8]
		a = w[12] + w[ 7] + C124;
		b = w[13] + w[ 4] + C125;
		c = w[14] + w[ 1] + C126;
		d = w[15] + w[ 8] + C127;
		// Serpent S7
		t1 = b ^ c;
		t2 = d ^ (c & t1);
		t3 = a ^ t2;
		t4 = d | t1;
		f = b ^ (t3 & t4);
		t5 = a & t3;
		h = t1 ^ t5;
		t6 = t3 ^ (t2 | f);
		g = t2 ^ (h & t6);
		e = (~t6) ^ (h & g);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		// Mix post-S-layer
		w[12] += T.e; w[13] += T.f; w[14] += T.g; w[15] += T.h;
		// G (diagonals)
		// G(0,5,10,15)
		w[ 0] += w[ 5] + C104; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 32);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 0] += w[ 5] + C105; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 16);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(1,6,11,12)
		w[ 1] += w[ 6] + C106; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 32);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 1] += w[ 6] + C107; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 16);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(2,7,8,13)
		w[ 2] += w[ 7] + C108; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 32);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 2] += w[ 7] + C109; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 16);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 63);
		// G(3,4,9,14)
		w[ 3] += w[ 4] + C110; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 32);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 3] += w[ 4] + C111; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 16);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 63);
	}

	private final void round4() {
		final L4 T = new L4();
		final long[] w = this.state;
		// G (columns)
		// G(0,4,8,12)
		w[ 0] += w[ 4] + C128; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 32);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 0] += w[ 4] + C129; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 16);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 63);
		// G(1,5,9,13)
		w[ 1] += w[ 5] + C130; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 32);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 1] += w[ 5] + C131; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 16);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(2,6,10,14)
		w[ 2] += w[ 6] + C132; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 32);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 2] += w[ 6] + C133; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 16);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(3,7,11,15)
		w[ 3] += w[ 7] + C134; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 32);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 3] += w[ 7] + C135; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 16);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 63);
		// S0 on [w00..w03], doped with [w15,w14,w13,w12]
		long a = w[ 0] + w[15] + C144;
		long b = w[ 1] + w[14] + C145;
		long c = w[ 2] + w[13] + C146;
		long d = w[ 3] + w[12] + C147;
		// Serpent S0
		long t1 = a ^ d;
		long t2 = c ^ t1;
		long t3 = b ^ t2;
		long h = (a & d) ^ t3;
		long t4 = a ^ (b & t1);
		long g = t3 ^ (c | t4);
		long t5 = t2 ^ t4;
		t5 = h & t5;
		long f = ~(t2 ^ t5);
		long e = ~(t4 ^ t5);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[0] ^= T.e; w[1] ^= T.f; w[2] ^= T.g; w[3] ^= T.h;
		// S1 on [w4..w7], doped with [w11,w10,w9,w8]
		a = w[ 4] + w[11] + C148;
		b = w[ 5] + w[10] + C149;
		c = w[ 6] + w[ 9] + C150;
		d = w[ 7] + w[ 8] + C151;
		// Serpent S1
		t1 = b ^ (~a);
		t2 = c ^ (a | t1);
		g = d ^ t2;
		t3 = b ^ (d | t1);
		t4 = t1 ^ g;
		h = t4 ^ (t2 & t3);
		t5 = t2 ^ t3;
		f = h ^ t5;
		e = t2 ^ (t4 & t5);
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[4] ^= T.e; w[5] ^= T.f; w[6] ^= T.g; w[7] ^= T.h;
		// S2 on [w8..w11], doped with [w7,w6,w5,w4]
		a = w[ 8] + w[ 7] + C152;
		b = w[ 9] + w[ 6] + C153;
		c = w[10] + w[ 5] + C154;
		d = w[11] + w[ 4] + C155;
		// Serpent S2
		t1 = ~a;
		t2 = b ^ d;
		e = t2 ^ (c & t1);
		t3 = c ^ t1;
		t4 = b & (c ^ e);
		h = t3 ^ t4;
		t5 = d | t4;
		long t6 = e | t3;
		g = a ^ (t5 & t6);
		f = (t2 ^ h) ^ (g ^ (d | t1));
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[8] ^= T.e; w[9] ^= T.f; w[10] ^= T.g; w[11] ^= T.h;
		// S3 on [w12..w15], doped with [w3,w2,w1,w0]
		a = w[12] + w[ 3] + C156;
		b = w[13] + w[ 2] + C157;
		c = w[14] + w[ 1] + C158;
		d = w[15] + w[ 0] + C159;
		// Serpent S3
		t1 = a ^ b;
		t2 = a & c;
		t3 = a | d;
		t4 = c ^ d;
		t5 = t2 | (t1 & t3);
		g = t4 ^ t5;
		t6 = t5 ^ (b ^ t3);
		e = t1 ^ (t4 & t6);
		t2 = g & e;
		f = t6 ^ t2;
		h = (b | d) ^ (t4 ^ t2);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		// Mix post-S-layer
		w[12] ^= T.e; w[13] ^= T.f; w[14] ^= T.g; w[15] ^= T.h;
		// G (diagonals)
		// G(0,5,10,15)
		w[ 0] += w[ 5] + C136; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 32);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 0] += w[ 5] + C137; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 16);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(1,6,11,12)
		w[ 1] += w[ 6] + C138; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 32);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 1] += w[ 6] + C139; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 16);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(2,7,8,13)
		w[ 2] += w[ 7] + C140; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 32);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 2] += w[ 7] + C141; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 16);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 63);
		// G(3,4,9,14)
		w[ 3] += w[ 4] + C142; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 32);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 3] += w[ 4] + C143; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 16);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 63);
	}

	private final void round5() {
		final L4 T = new L4();
		final long[] w = this.state;
		// G (columns)
		// G(0,4,8,12)
		w[ 0] += w[ 4] + C160; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 32);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 0] += w[ 4] + C161; w[12] ^= w[ 0];  w[12] = Long.rotateRight(w[12], 16);
		w[ 8] += w[12];        w[ 4] ^= w[ 8];  w[ 4] = Long.rotateRight(w[ 4], 63);
		// G(1,5,9,13)
		w[ 1] += w[ 5] + C162; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 32);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 1] += w[ 5] + C163; w[13] ^= w[ 1];  w[13] = Long.rotateRight(w[13], 16);
		w[ 9] += w[13];        w[ 5] ^= w[ 9];  w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(2,6,10,14)
		w[ 2] += w[ 6] + C164; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 32);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 2] += w[ 6] + C165; w[14] ^= w[ 2];  w[14] = Long.rotateRight(w[14], 16);
		w[10] += w[14];        w[ 6] ^= w[10];  w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(3,7,11,15)
		w[ 3] += w[ 7] + C166; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 32);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 3] += w[ 7] + C167; w[15] ^= w[ 3];  w[15] = Long.rotateRight(w[15], 16);
		w[11] += w[15];        w[ 7] ^= w[11];  w[ 7] = Long.rotateRight(w[ 7], 63);
		// S4 on [w00..w03], doped with [w10,w15,w5,w12]
		long a = w[ 0] + w[10] + C176;
		long b = w[ 1] + w[15] + C177;
		long c = w[ 2] + w[ 5] + C178;
		long d = w[ 3] + w[12] + C179;
		// Serpent S4
		long t1 = a ^ d;
		long t2 = c ^ (d & t1);
		long h = t1 ^ (b | t2);
		long t3 = ~b;
		long e = t2 ^ (t1 | t3);
		long t4 = t1 ^ t3;
		long t5 = b | t2;
		long g = (a & e) ^ (t5 & t4);
		long f = (a ^ t2) ^ (t4 & g);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 0] += T.e; w[ 1] += T.f; w[ 2] += T.g; w[ 3] += T.h;
		// S5 on [w4..w7], doped with [w14,w11,w2,w9]
		a = w[ 4] + w[14] + C180;
		b = w[ 5] + w[11] + C181;
		c = w[ 6] + w[ 2] + C182;
		d = w[ 7] + w[ 9] + C183;
		// Serpent S5
		t1 = ~a;
		t2 = a ^ b;
		t3 = a ^ d;
		t4 = c ^ t1;
		e = t4 ^ (t2 | t3);
		t5 = d & e;
		f = t5 ^ (t2 ^ e);
		long t6 = t1 | e;
		t6 = t3 ^ t6;
		g = (t2 | t5) ^ t6;
		h = (b ^ t5) ^ (f & t6);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 4] += T.e; w[ 5] += T.f; w[ 6] += T.g; w[ 7] += T.h;
		// S6 on [w8..w11], doped with [w3,w0,w13,w6]
		a = w[ 8] + w[ 3] + C184;
		b = w[ 9] + w[ 0] + C185;
		c = w[10] + w[13] + C186;
		d = w[11] + w[ 6] + C187;
		// Serpent S6
		t1 = ~a;
		t2 = a ^ d;
		t3 = b ^ t2;
		t4 = c ^ (t1 | t2);
		f = b ^ t4;
		t5 = d ^ (t2 | f);
		t6 = t4 & t5;
		g = t3 ^ t6;
		t6 = t4 ^ t5;
		e = g ^ t6;
		h = (~t4) ^ (t3 & t6);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		w[ 8] += T.e; w[ 9] += T.f; w[10] += T.g; w[11] += T.h;
		// S7 on [w12..w15], doped with [w7,w4,w1,w8]
		a = w[12] + w[ 7] + C188;
		b = w[13] + w[ 4] + C189;
		c = w[14] + w[ 1] + C190;
		d = w[15] + w[ 8] + C191;
		// Serpent S7
		t1 = b ^ c;
		t2 = d ^ (c & t1);
		t3 = a ^ t2;
		t4 = d | t1;
		f = b ^ (t3 & t4);
		t5 = a & t3;
		h = t1 ^ t5;
		t6 = t3 ^ (t2 | f);
		g = t2 ^ (h & t6);
		e = (~t6) ^ (h & g);
		// LT32
		T.e = e; T.f = f; T.g = g; T.h = h;
		serpentLT32(T);
		// Mix post-S-layer
		w[12] += T.e; w[13] += T.f; w[14] += T.g; w[15] += T.h;
		// G (diagonals)
		// G(0,5,10,15)
		w[ 0] += w[ 5] + C168; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 32);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 24);
		w[ 0] += w[ 5] + C169; w[15] ^= w[ 0]; w[15] = Long.rotateRight(w[15], 16);
		w[10] += w[15];        w[ 5] ^= w[10]; w[ 5] = Long.rotateRight(w[ 5], 63);
		// G(1,6,11,12)
		w[ 1] += w[ 6] + C170; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 32);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 24);
		w[ 1] += w[ 6] + C171; w[12] ^= w[ 1]; w[12] = Long.rotateRight(w[12], 16);
		w[11] += w[12];        w[ 6] ^= w[11]; w[ 6] = Long.rotateRight(w[ 6], 63);
		// G(2,7,8,13)
		w[ 2] += w[ 7] + C172; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 32);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 24);
		w[ 2] += w[ 7] + C173; w[13] ^= w[ 2]; w[13] = Long.rotateRight(w[13], 16);
		w[ 8] += w[13];        w[ 7] ^= w[ 8]; w[ 7] = Long.rotateRight(w[ 7], 63);
		// G(3,4,9,14)
		w[ 3] += w[ 4] + C174; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 32);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 24);
		w[ 3] += w[ 4] + C175; w[14] ^= w[ 3]; w[14] = Long.rotateRight(w[14], 16);
		w[ 9] += w[14];        w[ 4] ^= w[ 9]; w[ 4] = Long.rotateRight(w[ 4], 63);
	}

	private static final class L4 {
		long e, f, g, h;
	}
	private static void serpentLT32(final L4 v) {
		int el = (int) v.e, eh = (int) (v.e >>> 32);
		int fl = (int) v.f, fh = (int) (v.f >>> 32);
		int gl = (int) v.g, gh = (int) (v.g >>> 32);
		int hl = (int) v.h, hh = (int) (v.h >>> 32);

		el = Integer.rotateLeft(el, 13);
		gl = Integer.rotateLeft(gl,  3);
		fl ^= el ^ gl;
		hl ^= gl ^ (el << 3);
		fl = Integer.rotateLeft(fl,  1);
		hl = Integer.rotateLeft(hl,  7);
		el ^= fl ^ hl;
		gl ^= hl ^ (fl << 7);
		el = Integer.rotateLeft(el,  5);
		gl = Integer.rotateLeft(gl, 22);

		eh = Integer.rotateLeft(eh, 13);
		gh = Integer.rotateLeft(gh,  3);
		fh ^= eh ^ gh;
		hh ^= gh ^ (eh << 3);
		fh = Integer.rotateLeft(fh,  1);
		hh = Integer.rotateLeft(hh,  7);
		eh ^= fh ^ hh;
		gh ^= hh ^ (fh << 7);
		eh = Integer.rotateLeft(eh,  5);
		gh = Integer.rotateLeft(gh, 22);

		v.e = (el & 0xFFFFFFFFL) | ((eh & 0xFFFFFFFFL) << 32);
		v.f = (fl & 0xFFFFFFFFL) | ((fh & 0xFFFFFFFFL) << 32);
		v.g = (gl & 0xFFFFFFFFL) | ((gh & 0xFFFFFFFFL) << 32);
		v.h = (hl & 0xFFFFFFFFL) | ((hh & 0xFFFFFFFFL) << 32);
	}
	// Round Constants C
	private static final long
		C000 = 0x428A2F98D728AE22L, C001 = 0x7137449123EF65CDL, C002 = 0xB5C0FBCFEC4D3B2FL, C003 = 0xE9B5DBA58189DBBCL,
		C004 = 0x3956C25BF348B538L, C005 = 0x59F111F1B605D019L, C006 = 0x923F82A4AF194F9BL, C007 = 0xAB1C5ED5DA6D8118L,
		C008 = 0xD807AA98A3030242L, C009 = 0x12835B0145706FBEL, C010 = 0x243185BE4EE4B28CL, C011 = 0x550C7DC3D5FFB4E2L,
		C012 = 0x72BE5D74F27B896FL, C013 = 0x80DEB1FE3B1696B1L, C014 = 0x9BDC06A725C71235L, C015 = 0xC19BF174CF692694L,
		C016 = 0xE49B69C19EF14AD2L, C017 = 0xEFBE4786384F25E3L, C018 = 0x0FC19DC68B8CD5B5L, C019 = 0x240CA1CC77AC9C65L,
		C020 = 0x2DE92C6F592B0275L, C021 = 0x4A7484AA6EA6E483L, C022 = 0x5CB0A9DCBD41FBD4L, C023 = 0x76F988DA831153B5L,
		C024 = 0x983E5152EE66DFABL, C025 = 0xA831C66D2DB43210L, C026 = 0xB00327C898FB213FL, C027 = 0xBF597FC7BEEF0EE4L,
		C028 = 0xC6E00BF33DA88FC2L, C029 = 0xD5A79147930AA725L, C030 = 0x06CA6351E003826FL, C031 = 0x142929670A0E6E70L,
		C032 = 0x27B70A8546D22FFCL, C033 = 0x2E1B21385C26C926L, C034 = 0x4D2C6DFC5AC42AEDL, C035 = 0x53380D139D95B3DFL,
		C036 = 0x650A73548BAF63DEL, C037 = 0x766A0ABB3C77B2A8L, C038 = 0x81C2C92E47EDAEE6L, C039 = 0x92722C851482353BL,
		C040 = 0xA2BFE8A14CF10364L, C041 = 0xA81A664BBC423001L, C042 = 0xC24B8B70D0F89791L, C043 = 0xC76C51A30654BE30L,
		C044 = 0xD192E819D6EF5218L, C045 = 0xD69906245565A910L, C046 = 0xF40E35855771202AL, C047 = 0x106AA07032BBD1B8L,
		C048 = 0x19A4C116B8D2D0C8L, C049 = 0x1E376C085141AB53L, C050 = 0x2748774CDF8EEB99L, C051 = 0x34B0BCB5E19B48A8L,
		C052 = 0x391C0CB3C5C95A63L, C053 = 0x4ED8AA4AE3418ACBL, C054 = 0x5B9CCA4F7763E373L, C055 = 0x682E6FF3D6B2B8A3L,
		C056 = 0x748F82EE5DEFB2FCL, C057 = 0x78A5636F43172F60L, C058 = 0x84C87814A1F0AB72L, C059 = 0x8CC702081A6439ECL,
		C060 = 0x90BEFFFA23631E28L, C061 = 0xA4506CEBDE82BDE9L, C062 = 0xBEF9A3F7B2C67915L, C063 = 0xC67178F2E372532BL,
		C064 = 0xCA273ECEEA26619CL, C065 = 0xD186B8C721C0C207L, C066 = 0xEADA7DD6CDE0EB1EL, C067 = 0xF57D4F7FEE6ED178L,
		C068 = 0x06F067AA72176FBAL, C069 = 0x0A637DC5A2C898A6L, C070 = 0x113F9804BEF90DAEL, C071 = 0x1B710B35131C471BL,
		C072 = 0x28DB77F523047D84L, C073 = 0x32CAAB7B40C72493L, C074 = 0x3C9EBE0A15C9BEBCL, C075 = 0x431D67C49C100D4CL,
		C076 = 0x4CC5D4BECB3E42B6L, C077 = 0x597F299CFC657E2AL, C078 = 0x5FCB6FAB3AD6FAECL, C079 = 0x6C44198C4A475817L,
		C080 = 0x7BA0EA2D98160007L, C081 = 0x7EABF2D0C21F964AL, C082 = 0x8DBE8D038B409545L, C083 = 0x90BB1721582E8285L,
		C084 = 0x99A2AD45936D4E61L, C085 = 0x9F86E289FE03E739L, C086 = 0xA84C4472FAA9A82FL, C087 = 0xB3DF34FCE89E0532L,
		C088 = 0xB99BB8D7B173534FL, C089 = 0xBC76CBAB1AEA1F9CL, C090 = 0xC226A69A780F3CC3L, C091 = 0xD304F19AA233957DL,
		C092 = 0xDE1BE20A212129DDL, C093 = 0xE39BB43755141950L, C094 = 0xEE84927CEA48DDD2L, C095 = 0xF3EDD2773C523B67L,
		C096 = 0xFBFDFE53A8D32F2AL, C097 = 0x0BEE2C7AB77E9E25L, C098 = 0x0E90181CF1B09E56L, C099 = 0x25F57204C725BED8L,
		C100 = 0x2DA45582CD598B32L, C101 = 0x3A52C34C203BFCF3L, C102 = 0x41DC0172CD1991C1L, C103 = 0x495796FCB33CC1C0L,
		C104 = 0x4BD31FC693F9F16EL, C105 = 0x533CDE2115F5A9A0L, C106 = 0x5F7ABFE36E99C1D3L, C107 = 0x66C206B310A57E6FL,
		C108 = 0x6DFCC6BC39603F61L, C109 = 0x7062F20F86FD1052L, C110 = 0x778D51277ADEC865L, C111 = 0x7EABA3CC25DA7048L,
		C112 = 0x8363ECCC37A5BE05L, C113 = 0x85BE1C253BEBA54EL, C114 = 0x93C04028F348BBC5L, C115 = 0x9F4A205FD05B2148L,
		C116 = 0xA19535651CA6D2DEL, C117 = 0xA627BB0FBF027BC7L, C118 = 0xACFA80891DA2F06BL, C119 = 0xB3C29B23031A7F9DL,
		C120 = 0xB602F6FAC7D3D74DL, C121 = 0xC36CEE0A10C7BA49L, C122 = 0xC7DC81EEA9EBAD4FL, C123 = 0xCE7B8471B0F809DFL,
		C124 = 0xD740288C84DF269CL, C125 = 0xE21DBA7AC2290607L, C126 = 0xEABBFF66BE175964L, C127 = 0xF56A9E60F62CEA92L,
		C128 = 0xFDE41D729D126EABL, C129 = 0x0434D0970E42E781L, C130 = 0x0A7CB752A3F1CD86L, C131 = 0x0EA7D22D6BCD7382L,
		C132 = 0x16F2987F9495A5EEL, C133 = 0x1D20CDCD45B8DE1EL, C134 = 0x213AF85A39B0C320L, C135 = 0x2964505C52A2F35BL,
		C136 = 0x2D738E114181E082L, C137 = 0x3B8CEA0E71C58AAFL, C138 = 0x4584E6AE9F54016EL, C139 = 0x515F4356903DCCC2L,
		C140 = 0x5356112DDFD5A8E9L, C141 = 0x5D1BC3EDBE2C897AL, C142 = 0x5F0DA9F8ED53548BL, C143 = 0x62EF0BE4D5492E78L,
		C144 = 0x64DE896EACE0BE7FL, C145 = 0x6E801BA3078AE05FL, C146 = 0x7BDB3595CDADF50AL, C147 = 0x7FA5377856834C98L,
		C148 = 0x818916BAD3D008A8L, C149 = 0x854E959F834021A7L, C150 = 0x926A82C27137E2C6L, C151 = 0x9622C7BA7D179197L,
		C152 = 0x97FDD5929D59CE21L, C153 = 0x9BB1CB7470162D7EL, C154 = 0xAE0B55609FFEA9D5L, C155 = 0xB1AE88AB4ECA7239L,
		C156 = 0xB8ECC9F6468460A1L, C157 = 0xC1EB8968A81A3124L, C158 = 0xC911DD821BB6B418L, C159 = 0xCCA11FE32D0C58D0L,
		C160 = 0xD1F32F1DC075F98EL, C161 = 0xD73F80A15C7F9559L, C162 = 0xE386413E2BA10D86L, C163 = 0xE7029B81F47D3BC8L,
		C164 = 0xEC388D87354F7A75L, C165 = 0xF1690C4745239F8EL, C166 = 0xF84BFDF9A79326A9L, C167 = 0xFD6FFBC9A4098858L,
		C168 = 0x07A8360909C9D497L, C169 = 0x0B0BACDCCADADE59L, C170 = 0x101C99A1CFD8507EL, C171 = 0x11CBC6DF1BFFDF46L,
		C172 = 0x1A2F419AE11F18BEL, C173 = 0x1BDB1582316A483FL, C174 = 0x20DB4361B051B90DL, C175 = 0x2925FCB6FC1AF92FL,
		C176 = 0x2ACCE94FE8AAE481L, C177 = 0x330785F57FA19A14L, C178 = 0x34AB416DF8BC612DL, C179 = 0x39934D5D711A4285L,
		C180 = 0x482F78030DE6F21CL, C181 = 0x4B690017EA3B3F0BL, C182 = 0x4D050276F875CF0FL, C183 = 0x503B85D5862F33B4L,
		C184 = 0x55098D4B66273E18L, C185 = 0x59D320E2772F0DD4L, C186 = 0x602E5F95CBD334A8L, C187 = 0x64EDB71FBCA1AC6CL,
		C188 = 0x69A8BC6CFBB97C46L, C189 = 0x7ADCC95209F83FE2L, C190 = 0x7C6A5CD5F11FB30FL, C191 = 0x842760B875F1A902L;
}