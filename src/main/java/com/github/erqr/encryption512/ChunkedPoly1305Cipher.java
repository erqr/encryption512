package com.github.erqr.encryption512;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Chunked stream cipher with per-chunk Poly1305 authentication.
 *
 * Preamble: "CSCH"(4) | nonceBase[16]
 *   - Per-chunk nonce = nonceBase[16] || u64le(seq)  // 24 bytes (derived, not sent per chunk)
 *
 * Per-chunk record: header(13) | ciphertext | tag(16)
 *   header (public) = u64le(seq) | u32le(ptLen) | u8 flags
 *   AAD for MAC = header || macKey'   // 13 + 32 bytes
 *
 * Tag computation (Poly1305):
 *   tag = Poly1305(OTK, pad16(AAD) || pad16(ciphertext) || le64(lenAAD) || le64(lenCiphertext))
 *   - Lengths are encoded as 64-bit little-endian (RFC 8439 style).
 *
 * OTK derivation (domain-separated). To derive the OTK for Poly1305:
 *     OTK (32 bytes) = first 32 bytes of KS where
 *       KS = generateKeystreamBlock(OTK_LABEL, nonce_chunk, counter=0)  // domain-separated
 *   Counter 0 remains reserved for OTK derivation.
 */
final class ChunkedPoly1305Cipher {

	// ===== Parameters/constants =====
	static final byte[] MAGIC = new byte[]{ 'C','S','C','H' };

	// Default chunk when caller does not specify
	static final int DEFAULT_CHUNK_SIZE = 1 << 20; // 1 MiB

	static final int BLOCK_SIZE     = 128;      // Keystream per logical block
	static final int NONCE_BASE_LEN = 16;       // Nonce base sent in the preamble
	static final int NONCE_LEN      = 24;       // Effective per-chunk nonce (base16 + seq8)
	static final int TAG_LEN        = 16;       // Poly1305 tag
	static final int OTK_LEN        = 32;       // OTK Key
	static final long COUNTER_START = 1L;       // Initial counter for data keystream (0 reserved for OTK)
	static final int HEADER_LEN     = 8 + 4 + 1;// 13 bytes
	static final int POLY1305_LEN_BLOCK = 16;
	static final int MAC_KEY_PRIME_LEN = 32;
	static final int LONGS_PER_BLOCK = BLOCK_SIZE >>> 3; // 128 bytes -> 16 longs

	static final byte[] KS_LABEL  = new byte[]{ 'K','S','L','A','B','E','L','1' }; // keystream domain
	static final byte[] OTK_LABEL = new byte[]{ 'O','T','K','L','A','B','E','L' }; // OTK derivation domain

	private static final byte[] ZERO16    = new byte[16];

	private static final int FLAG_LAST = 0x01;
	private static final int FLAGS_KNOWN_MASK = FLAG_LAST;

	// ===== Constant-time comparison =====
	private static boolean ctEqual(byte[] a, byte[] b) {
		// Constant-time comparison to avoid timing side channels (especially for MAC tags).
		if (a == b) return true;
		if (a == null || b == null) return false;
		int diff = a.length ^ b.length;
		int max = Math.max(a.length, b.length);
		for (int i = 0; i < max; i++) {
			int ai = (i < a.length) ? (a[i] & 0xFF) : 0;
			int bi = (i < b.length) ? (b[i] & 0xFF) : 0;
			diff |= (ai ^ bi);
		}
		return diff == 0;
	}

	// ===== ByteArrayOutputStream with zeroing =====
	private static final class ZeroingByteArrayOutputStream extends ByteArrayOutputStream {
		ZeroingByteArrayOutputStream(int size) { super(size); }
		byte[] getBuffer() { return this.buf; }  // unsafe view: use up to getCount()
		int getCount() { return this.count; }
		void resetAndZero() {
			Arrays.fill(this.buf, 0, this.count, (byte)0);
			this.count = 0;
		}
	}

	// ===== New Cipher from ID =====
	private static StreamCipher cipher(int cipherId, byte[] encKeyCopy) {
		return cipherId == 0 ? new QZE512(encKeyCopy) : new XChaCha20(encKeyCopy);
	}

	// ===== Strictly require a 16-byte nonce base, not all zeros. =====
	private static byte[] requireNonceBase16(byte[] src) {
		if (src == null) throw new IllegalArgumentException("nonceBase is null");
		if (src.length != NONCE_BASE_LEN) {
			throw new IllegalArgumentException("nonceBase must be exactly 16 bytes");
		}
		boolean allZero = true;
		for (byte b : src) { if (b != 0) { allZero = false; break; } }
		if (allZero) throw new IllegalArgumentException("nonceBase must not be all-zero");
		return Arrays.copyOfRange(src, 0, NONCE_BASE_LEN);
	}

	// ===== Poly1305 helpers (pad16 and tag computation) =====
	private static void pad16(Poly1305 p, int len) {
		int rem = len & 0x0F;
		if (rem != 0) {
			int pad = 16 - rem;
			p.update(ZERO16, 0, pad);
		}
	}

	private static void deriveOtk(StreamCipher cipher, byte[] nonce, byte[] otkOut, byte[] blockTmp, long[] ksTmp) {
		Objects.requireNonNull(cipher,   "cipher");
		Objects.requireNonNull(nonce,    "nonce");
		Objects.requireNonNull(otkOut,   "otkOut");
		Objects.requireNonNull(blockTmp, "blockTmp");
		Objects.requireNonNull(ksTmp,    "ksTmp");

		if (nonce.length != NONCE_LEN) {
			throw new IllegalArgumentException("nonce must be exactly " + NONCE_LEN + " bytes");
		}
		if (otkOut.length < OTK_LEN) {
			throw new IllegalArgumentException("otkOut must be at least " + OTK_LEN + " bytes");
		}
		if (blockTmp.length < BLOCK_SIZE) {
			throw new IllegalArgumentException("blockTmp must be at least " + BLOCK_SIZE + " bytes");
		}
		if (ksTmp.length < LONGS_PER_BLOCK) {
			throw new IllegalArgumentException("ksTmp must be at least " + LONGS_PER_BLOCK + " longs");
		}

		try {
			// Counter=0 is reserved for OTK derivation (domain-separated via OTK_LABEL).
			cipher.generateKeystreamBlock(OTK_LABEL, nonce, 0L, blockTmp, 0, ksTmp);
			System.arraycopy(blockTmp, 0, otkOut, 0, 32);
		} finally {
			// Wipe temporary buffers (best-effort), even on exception
			Arrays.fill(blockTmp, (byte)0);
			Arrays.fill(ksTmp, 0L);
		}
	}

	private static void poly1305Tag(Poly1305 p, byte[] otk,
									byte[] header, int headerLen,
									byte[] macKeyPrime,
									byte[] ct, int ctLen,
									byte[] lensTmp, byte[] tagOut) {
		// Precondition checks (defensive)
		Objects.requireNonNull(p,            "p");
		Objects.requireNonNull(otk,          "otk");
		Objects.requireNonNull(header,       "header");
		Objects.requireNonNull(macKeyPrime,  "macKeyPrime");
		Objects.requireNonNull(ct,           "ct");
		Objects.requireNonNull(lensTmp,      "lensTmp");
		Objects.requireNonNull(tagOut,       "tagOut");

		if (otk.length < OTK_LEN) {
			throw new IllegalArgumentException("otk must be at least " + OTK_LEN + " bytes");
		}
		if (macKeyPrime.length != MAC_KEY_PRIME_LEN) {
			throw new IllegalArgumentException("macKeyPrime must be exactly " + MAC_KEY_PRIME_LEN + " bytes");
		}
		if (headerLen < 0 || headerLen > header.length) {
			throw new IllegalArgumentException("headerLen out of range");
		}
		if (ctLen < 0 || ctLen > ct.length) {
			throw new IllegalArgumentException("ctLen out of range");
		}
		if (lensTmp.length < POLY1305_LEN_BLOCK) {
			throw new IllegalArgumentException("lensTmp must be at least " + POLY1305_LEN_BLOCK + " bytes");
		}
		if (tagOut.length < TAG_LEN) {
			throw new IllegalArgumentException("tagOut must be at least " + TAG_LEN + " bytes");
		}
		// Prevent integer overflow on AAD length computation
		if (headerLen > Integer.MAX_VALUE - MAC_KEY_PRIME_LEN) {
			throw new IllegalArgumentException("AAD length overflow");
		}

		p.init(otk);

		// AAD: header (13 bytes, public) then macKey′ (32 bytes, secret). Binds header to the MAC domain.
		p.update(header, 0, headerLen);
		p.update(macKeyPrime, 0, MAC_KEY_PRIME_LEN);

		// pad16 over the total AAD length
		int aadLen = headerLen + MAC_KEY_PRIME_LEN;
		pad16(p, aadLen);

		// Ciphertext
		if (ctLen > 0) p.update(ct, 0, ctLen);
		pad16(p, ctLen);

		// Lengths, per RFC 8439 (LE64 for aadLen and ctLen)
		Pack.putLE64(lensTmp, 0,  (long) aadLen);
		Pack.putLE64(lensTmp, 8,  (long) ctLen);
		p.update(lensTmp, 0, 16);

		p.doFinal(tagOut, 0);

		// Wipe temporary length buffer
		Arrays.fill(lensTmp, (byte)0);
	}

	/**
	 * XORs in[inOff..inOff+len) with the keystream produced by (K, label, nonce, counterStart),
	 * writing to out[outOff..outOff+len).
	 *
	 * - The counter is a 64-bit value advanced per 128-byte block (mod 2^64).
	 * - Endianness contract: StreamCipher.generateKeystreamBlock(label, nonce, counter, long[] outWords)
	 *   must fill outWords with BLOCK_SIZE/8 little-endian 64-bit words whose byte layout matches the
	 *   byte[] variant of the keystream. The least-significant byte of each word corresponds to the
	 *   first keystream byte of that word. This is relied upon by u64le/putU64LE to XOR 8 bytes at a time.
	 */
	private static void xor(StreamCipher cipher, byte[] label, byte[] nonce, long counterStart,
							byte[] in, int inOff, int len,
							byte[] out, int outOff, long[] keystreamTmp, int counterStride) {
		// Precondition checks (defensive)
		Objects.requireNonNull(cipher,       "cipher");
		Objects.requireNonNull(label,        "label");
		Objects.requireNonNull(nonce,        "nonce");
		Objects.requireNonNull(in,           "in");
		Objects.requireNonNull(out,          "out");
		Objects.requireNonNull(keystreamTmp, "keystreamTmp");

		if (label.length !=  8) throw new IllegalArgumentException("label must be 8 bytes");
		if (nonce.length != 24) throw new IllegalArgumentException("nonce must be 24 bytes");

		if (keystreamTmp.length < LONGS_PER_BLOCK) {
			throw new IllegalArgumentException("keystreamTmp must be at least " + LONGS_PER_BLOCK + " longs");
		}

		if (counterStride <= 0) {
			throw new IllegalArgumentException("counterStride must be > 0");
		}

		if (inOff < 0 || outOff < 0 || len < 0) {
			throw new IllegalArgumentException("negative offsets/length");
		}
		if (inOff  >  in.length - len) {
			throw new IllegalArgumentException("in range (inOff,len) exceeds input size");
		}
		if (outOff > out.length - len) {
			throw new IllegalArgumentException("out range (outOff,len) exceeds output size");
		}

		// Forbid overlapping regions (allow only exact in-place: in == out && inOff == outOff)
		if (in == out) {
			int inStart = inOff, inEnd = inOff + len;
			int outStart = outOff, outEnd = outOff + len;
			boolean overlap = (inStart < outEnd) && (outStart < inEnd);
			if (overlap && inOff != outOff) {
				throw new IllegalArgumentException(
					"input/output ranges overlap; use identical offsets (in-place) or distinct arrays (inOff=" + inOff +
					", outOff=" + outOff + ", len=" + len + ")"
				);
			}
		}

		if (len == 0) return;

		long counter = counterStart;
		int inPos    = inOff;
		int outPos   = outOff;

		final int fullBlocks = len / BLOCK_SIZE;  // count of 128-byte blocks
		final int tail       = len % BLOCK_SIZE;  // remaining bytes

		try {
			// Full blocks
			for (int b = 0; b < fullBlocks; b++) {
				// Generate one 128-byte keystream block as 16 longs (LE words)
				cipher.generateKeystreamBlock(label, nonce, counter, keystreamTmp);
				// Advance counter per keystream block
				counter += counterStride;

				// Fast-path: XOR 8 bytes at a time (64-bit little-endian words)
				// Note: when (inPos|outPos) is 8-byte aligned some JVMs/CPUs may perform slightly better,
				// but HotSpot generally handles unaligned VarHandle-backed accesses efficiently
				final int inBase  = inPos;
				final int outBase = outPos;
				int offBytes = 0;
				for (int w = 0; w < LONGS_PER_BLOCK; w++, offBytes += 8) {
					long a = Pack.getLE64(in,  inBase  + offBytes);
					long k = keystreamTmp[w]; // LE mapping of the keystream word
					Pack.putLE64(out, outBase + offBytes, a ^ k);
				}

				inPos  += BLOCK_SIZE;
				outPos += BLOCK_SIZE;
			}

			// Tail (partial block)
			if (tail != 0) {
				cipher.generateKeystreamBlock(label, nonce, counter, keystreamTmp);
				counter += counterStride;

				final int words = tail >>> 3; // full 8-byte words
				final int rem   = tail & 7;   // remaining bytes

				// Process full 8-byte words in the tail using an accumulating byte offset
				int offBytes = 0;
				for (int w = 0; w < words; w++, offBytes += 8) {
					long a = Pack.getLE64(in,  inPos  + offBytes);
					long k = keystreamTmp[w];
					Pack.putLE64(out, outPos + offBytes, a ^ k);
				}

				// Tail: consume LE bytes from the next keystream word (k >>>= 8 per byte)
				if (rem != 0) {
					long k = keystreamTmp[words];
					int ib = inPos  + offBytes; // start at next byte after the last 8-byte word
					int ob = outPos + offBytes;
					for (int r = 0; r < rem; r++) {
						out[ob + r] = (byte) (in[ib + r] ^ (byte) (k & 0xFF));
						k >>>= 8; // consume next byte from the keystream word (LE)
					}
				}
			}
		} finally {
			// Wipe keystream longs
			Arrays.fill(keystreamTmp, 0L);
		}
	}

	// ===== Chunked Streams =====

	// OutputStream: Encrypts data into authenticated chunks (Poly1305)
	static final class ChunkedEncryptingOutputStream extends OutputStream {
		private final OutputStream out;
		private final byte[] nonceBase16; // sent in the preamble
		private final ZeroingByteArrayOutputStream plainBuf;

		private final boolean statsEnabled; // when true, prints throughput/time statistics on close(); otherwise silent

		private final StreamCipher cipher;
		private final Poly1305 poly1305;
		private final int counterStride;
		private final int chunkSize;
		private final byte[] macKeyPrime;
		private long seqNo = 0L; // u64
		private boolean closed = false;
		private boolean wrotePreamble = false;

		private long time;
		private long dataSize;

		// Reused buffers to avoid per-chunk allocations
		private final byte[] headerBuf = new byte[HEADER_LEN];
		private final byte[] nonceBuf  = new byte[NONCE_LEN];
		private final byte[] lensTmp   = new byte[POLY1305_LEN_BLOCK];
		private final byte[] tagTmp    = new byte[TAG_LEN];
		private final byte[] otkBuf    = new byte[OTK_LEN];
		private final byte[] blockTmp  = new byte[BLOCK_SIZE];
		private final long[] ksTmp     = new long[BLOCK_SIZE/8];

		ChunkedEncryptingOutputStream(OutputStream out, byte[] encKey, byte[] macKeyPrime, byte[] nonceBase, int chunkSize, boolean statsEnabled, int cipherId) {
			this.out = out;

			if (encKey == null || macKeyPrime == null) throw new IllegalArgumentException("null keys");
			if (macKeyPrime.length != 32) throw new IllegalArgumentException("macKeyPrime must be exactly 32 bytes");
			if (chunkSize <= 0) throw new IllegalArgumentException("chunkSize must be > 0");

			this.statsEnabled = statsEnabled;

			// Defensive copies to avoid external mutation/aliasing
			byte[] encKeyCopy = Arrays.copyOf(encKey, encKey.length);
			this.macKeyPrime = Arrays.copyOf(macKeyPrime, macKeyPrime.length);
			this.cipher = cipher(cipherId, encKeyCopy);
			this.counterStride = cipher.counterStride();

			this.poly1305 = new Poly1305();

			this.chunkSize = chunkSize;

			this.nonceBase16 = requireNonceBase16(nonceBase);

			this.time = System.nanoTime();
			this.dataSize = 0L;

			// Pre-allocate up to chunkSize
			this.plainBuf = new ZeroingByteArrayOutputStream(this.chunkSize);
		}

		private void ensureOpen() throws IOException {
			if (closed) throw new IOException("stream closed");
		}

		private void ensurePreamble() throws IOException {
			if (!wrotePreamble) {
				out.write(MAGIC);
				out.write(nonceBase16); // 16 bytes
				wrotePreamble = true;
			}
		}

		// Wipes all transient per-chunk buffers (header, nonce, OTK, tag, lens, temp block, keystream)
		private void wipeTransient() {
			Arrays.fill(headerBuf, (byte)0);
			Arrays.fill(nonceBuf,  (byte)0);
			Arrays.fill(otkBuf,    (byte)0);
			Arrays.fill(tagTmp,    (byte)0);
			Arrays.fill(lensTmp,   (byte)0);
			Arrays.fill(blockTmp,  (byte)0);
			Arrays.fill(ksTmp, 0L);
		}

		// Wipes buffered plaintext/ciphertext in the chunk buffer (best-effort)
		private void wipePlainBuf() {
			try {
				int n = plainBuf.getCount();
				if (n > 0) {
					Arrays.fill(plainBuf.getBuffer(), 0, n, (byte)0);
				}
			} catch (Throwable ignore) {
				// best-effort
			} finally {
				plainBuf.resetAndZero();
			}
		}

		// Poison the stream after a hard failure: destroy cipher, wipe keys and try closing 'out'
		private void poisonAndCloseSilently() {
			try { cipher.destroy(); } catch (Throwable ignore) {}
			try { Arrays.fill(macKeyPrime, (byte)0); } catch (Throwable ignore) {}
			try { Arrays.fill(nonceBase16, (byte)0); } catch (Throwable ignore) {}
			try { out.close(); } catch (Throwable ignore) {}
			closed = true;
		}

		@Override public void write(int b) throws IOException {
			ensureOpen();
			ensurePreamble();
			try {
				plainBuf.write(b);
				if (plainBuf.size() >= chunkSize) flushChunk(false);
			} catch (IOException ioe) {
				wipePlainBuf();
				poisonAndCloseSilently();
				throw ioe;
			}
		}

		@Override public void write(byte[] b, int off, int len) throws IOException {
			ensureOpen();
			if (b == null) throw new NullPointerException();
			if (off < 0 || len < 0 || off > b.length - len) throw new IndexOutOfBoundsException();

			ensurePreamble();
			int i = off, remaining = len;
			try {
				while (remaining > 0) {
					int space = chunkSize - plainBuf.size();
					int take = Math.min(space, remaining);
					plainBuf.write(b, i, take);
					i += take;
					remaining -= take;
					if (plainBuf.size() >= chunkSize) flushChunk(false);
				}
			} catch (IOException ioe) {
				wipePlainBuf();
				poisonAndCloseSilently();
				throw ioe;
			}
		}

		@Override public void flush() throws IOException {
			ensureOpen();
			ensurePreamble();
			try {
				// Emit partial chunk (last=0) if present; never emits empty non-last
				if (plainBuf.size() > 0) flushChunk(false);
				out.flush();
			} catch (IOException ioe) {
				wipePlainBuf();
				poisonAndCloseSilently();
				throw ioe;
			}
		}

		@Override public void close() throws IOException {
			if (closed) return;
			try {
				ensurePreamble();
				// Emit last chunk (may be empty) with last=1
				try {
					flushChunk(true);
					out.flush();
				} catch (IOException ioe) {
					// Best-effort wipe before rethrow
					wipePlainBuf();
					wipeTransient();
					throw ioe;
				}
			} finally {
				closed = true;
				try {
					// Securely destroy cipher material
					cipher.destroy();
				} catch (Throwable ignore) {}
				// Wipe keys and base nonce
				try { if (macKeyPrime != null) Arrays.fill(macKeyPrime, (byte)0); } catch (Throwable ignore) {}
				try { if (nonceBase16 != null) Arrays.fill(nonceBase16, (byte)0); } catch (Throwable ignore) {}
				// Wipe any residual per-chunk scratch and buffered data
				wipePlainBuf();
				wipeTransient();
				if (statsEnabled) {
					TransferStats.showStatistics(System.nanoTime() - time, dataSize);
				}
			}
		}

		private void flushChunk(boolean last) throws IOException {
			if (seqNo < 0 || (!last && seqNo == Long.MAX_VALUE)) {
				throw new IOException("sequence overflow");
			}
			int ptLen = plainBuf.getCount();
			if (!last && ptLen == 0) return;
			if (ptLen > chunkSize) throw new IOException("chunk larger than configured chunkSize");

			try {
				// Header: u64le(seq) | u32le(ptLen) | u8 flags
				Pack.putLE64(headerBuf, 0, seqNo);
				Pack.putLE32(headerBuf, 8, ptLen);
				headerBuf[12] = (byte) (last ? FLAG_LAST : 0);

				// Nonce derived from preamble + seq (into reusable buffer)
				System.arraycopy(nonceBase16, 0, nonceBuf, 0, NONCE_BASE_LEN);
				Pack.putLE64(nonceBuf, NONCE_BASE_LEN, seqNo);

				// Encrypt in place: plaintext buffer becomes ciphertext
				if (ptLen > 0) {
					byte[] buf = plainBuf.getBuffer();
					xor(cipher, KS_LABEL, nonceBuf, COUNTER_START, buf, 0, ptLen, buf, 0, ksTmp, counterStride); // in-place
				}

				// Per-chunk unique OTK and Poly1305 tag (over ciphertext in place)
				// AAD: [header || macKey']
				deriveOtk(cipher, nonceBuf, otkBuf, blockTmp, ksTmp);
				poly1305Tag(poly1305, otkBuf,
							headerBuf, HEADER_LEN,
							macKeyPrime,
							plainBuf.getBuffer(), ptLen,
							lensTmp, tagTmp);

				// Write: [header | ciphertext | tag]
				out.write(headerBuf);
				if (ptLen > 0) out.write(plainBuf.getBuffer(), 0, ptLen);
				out.write(tagTmp);

				// Next chunk
				if (!last) {
					seqNo++;
				}

				dataSize += ptLen;

				// Clear plaintext (now ciphertext) region and reset buffer
				plainBuf.resetAndZero();

			} catch (IOException ioe) {
				// On failure: wipe what we may have in memory and poison the stream
				wipePlainBuf();          // clear any buffered plaintext/ciphertext
				wipeTransient();         // clear per-chunk scratch
				poisonAndCloseSilently();
				throw ioe;
			} finally {
				// Always wipe scratch, even on success
				wipeTransient();
			}
		}
	}

	// InputStream: Decrypts and verifies authenticated chunks (Poly1305)
	static final class ChunkedDecryptingInputStream extends InputStream {
		private final InputStream in;
		private final DataInputStream data;

		private byte[] nonceBase16 = null;          // read from preamble, used for per-chunk nonces
		private final byte[] expectedNonceBase16;   // from container header (for validation)
		private final int maxChunkSize;             // from container header

		private final boolean statsEnabled; // when true, prints throughput/time statistics on close(); otherwise silent

		private final StreamCipher cipher;
		private final Poly1305 poly1305;
		private final int counterStride;
		private final byte[] macKeyPrime;

		// Plaintext window over ctBuf (after in-place decryption)
		private int plainLen = 0;
		private int pos = 0;
		private boolean reachedLast = false;
		private long expectedSeq = 0L;
		private boolean preambleRead = false;

		private boolean poisoned = false;

		private long time;
		private long dataSize;

		// Reused buffers to avoid per-chunk allocations
		private final byte[] hdrBuf   = new byte[HEADER_LEN];
		private final byte[] nonceBuf = new byte[NONCE_LEN];
		private byte[] ctBuf;                        // sized to maxChunkSize
		private final byte[] lensTmp  = new byte[POLY1305_LEN_BLOCK];
		private final byte[] tagBuf   = new byte[TAG_LEN];
		private final byte[] tagTmp   = new byte[TAG_LEN];
		private final byte[] otkBuf   = new byte[OTK_LEN];
		private final byte[] blockTmp = new byte[BLOCK_SIZE];
		private final long[] ksTmp     = new long[BLOCK_SIZE/8];

		ChunkedDecryptingInputStream(InputStream in, byte[] encKey, byte[] macKeyPrime, byte[] headerNonceBase16, int expectedChunkSize, boolean statsEnabled, int cipherId) {
			this.in = in;
			this.data = new DataInputStream(in);

			if (encKey == null || macKeyPrime == null) throw new IllegalArgumentException("null keys");
			if (macKeyPrime.length != 32) throw new IllegalArgumentException("macKeyPrime must be exactly 32 bytes");

			this.expectedNonceBase16 = (headerNonceBase16 != null) ? requireNonceBase16(headerNonceBase16) : null;

			this.statsEnabled = statsEnabled;

			byte[] encKeyCopy = Arrays.copyOf(encKey, encKey.length);
			this.macKeyPrime = Arrays.copyOf(macKeyPrime, macKeyPrime.length);
			this.cipher = cipher(cipherId, encKeyCopy);
			this.counterStride = cipher.counterStride();

			this.poly1305 = new Poly1305();

			this.maxChunkSize = expectedChunkSize;

			this.time = System.nanoTime();
			this.dataSize = 0L;

			this.ctBuf  = new byte[Math.max(1, this.maxChunkSize)];
		}

		private void ensurePreamble() throws IOException {
			if (preambleRead) return;

			byte[] magic = new byte[MAGIC.length];
			try {
				data.readFully(magic);
			} catch (EOFException eof) {
				throw new EOFException("Truncated while reading magic (expected " + MAGIC.length + " bytes)");
			}
			if (!ctEqual(magic, MAGIC)) {
				Arrays.fill(magic, (byte)0); // best-effort
				throw new IOException("Invalid magic");
			}
			Arrays.fill(magic, (byte)0); // not secret, but cheap

			byte[] base = new byte[NONCE_BASE_LEN];
			try {
				data.readFully(base);
			} catch (EOFException eof) {
				Arrays.fill(base, (byte)0);
				throw new EOFException("Truncated while reading nonceBase (expected " + NONCE_BASE_LEN + " bytes)");
			}

			// Inline validation for non-all-zero; then copy defensively
			boolean allZero = true;
			for (byte b : base) { if (b != 0) { allZero = false; break; } }
			if (allZero) {
				Arrays.fill(base, (byte)0);
				throw new IOException("nonceBase must not be all-zero");
			}
			this.nonceBase16 = Arrays.copyOf(base, NONCE_BASE_LEN);
			Arrays.fill(base, (byte)0);

			if (expectedNonceBase16 != null && !ctEqual(expectedNonceBase16, this.nonceBase16)) {
				throw new IOException("Nonce base mismatch between header and preamble");
			}

			preambleRead = true;
		}

		@Override public int read() throws IOException {
			if (poisoned) throw new IOException("stream poisoned due to prior MAC failure");
			if (!ensurePlain()) return -1;
			int v = ctBuf[pos++] & 0xFF;
			if (pos >= plainLen) {
				// Zero consumed plaintext window
				Arrays.fill(ctBuf, 0, plainLen, (byte)0);
				plainLen = 0;
				pos = 0;
			}
			return v;
		}

		@Override
		public int read(byte[] b, int off, int len) throws IOException {
			if (poisoned) throw new IOException("stream poisoned due to prior MAC failure");
			if (b == null) throw new NullPointerException();
			// Safe bound checks (prevents overflow on off + len)
			if (off < 0 || len < 0 || off > b.length - len) throw new IndexOutOfBoundsException();
			// InputStream contract: len == 0 must return 0
			if (len == 0) return 0;

			if (!ensurePlain()) return -1;
			int n = Math.min(len, plainLen - pos);
			System.arraycopy(ctBuf, pos, b, off, n);
			pos += n;
			if (pos >= plainLen) {
				Arrays.fill(ctBuf, 0, plainLen, (byte)0);
				plainLen = 0;
				pos = 0;
			}
			return n;
		}

		static final class AuthenticationException extends IOException {
			private static final long serialVersionUID = 1L;
			AuthenticationException(String message) { super(message); }
			AuthenticationException(String message, Throwable cause) { super(message, cause); }
		}

		private boolean ensurePlain() throws IOException {
			if (pos < plainLen) return true;
			if (reachedLast) return false;

			ensurePreamble();

			// Read fixed header (13 bytes) into reusable buffer
			data.readFully(hdrBuf, 0, HEADER_LEN);

			long seq = Pack.getLE64(hdrBuf, 0);
			int flags = hdrBuf[12] & 0xFF;
			if ((flags & ~FLAGS_KNOWN_MASK) != 0) {
				throw new IOException(String.format("Unsupported flags 0x%02X at seq=%d", flags, seq));
			}
			long ptLenU32 = Pack.getLE32(hdrBuf, 8) & 0xFFFFFFFFL;
			if (ptLenU32 > Integer.MAX_VALUE) {
				throw new IOException("Invalid chunk size > Integer.MAX_VALUE: " + ptLenU32);
			}
			int len = (int) ptLenU32;
			if (seq != expectedSeq) throw new IOException("Invalid sequence: expected " + expectedSeq + ", got " + seq);
			if (maxChunkSize > 0 && len > maxChunkSize) {
				throw new IOException("Chunk size " + len + " exceeds maxChunkSize " + maxChunkSize);
			}

			// Read ciphertext and tag into reusable buffers
			ensureCtCapacity(len);
			data.readFully(ctBuf, 0, len);
			data.readFully(tagBuf, 0, TAG_LEN);

			// Nonce for this seq (into reusable buffer)
			System.arraycopy(nonceBase16, 0, nonceBuf, 0, NONCE_BASE_LEN);
			Pack.putLE64(nonceBuf, NONCE_BASE_LEN, seq);

			// Derive OTK and verify Poly1305: AAD = [header || macKey'], CT = ciphertext
			deriveOtk(cipher, nonceBuf, otkBuf, blockTmp, ksTmp);
			poly1305Tag(poly1305, otkBuf,
						hdrBuf, HEADER_LEN,
						macKeyPrime,
						ctBuf, len,
						lensTmp, tagTmp);

			boolean ok = ctEqual(tagTmp, tagBuf);

			// Wipe sensitive temporaries early
			Arrays.fill(otkBuf, (byte)0);
			Arrays.fill(tagTmp, (byte)0);

			if (!ok) {
				// On MAC failure, clean and abort
				Arrays.fill(ctBuf, 0, len, (byte)0);
				Arrays.fill(tagBuf, (byte)0);
				Arrays.fill(hdrBuf, (byte)0);
				Arrays.fill(nonceBuf, (byte)0);
				Arrays.fill(macKeyPrime, (byte)0);
				Arrays.fill(ksTmp, 0L);
				Arrays.fill(blockTmp, (byte)0);
				poisoned = true;
				try { cipher.destroy(); } catch (Throwable ignore) {}
				throw new AuthenticationException("Invalid MAC (seq=" + seq + ")");
			}

			// If this is an empty final chunk, expose EOF to callers (no plaintext window).
			if (len == 0) {
				if ((flags & FLAG_LAST) == 0) {
					// Defensive: zero-length non-last chunk is not expected by the writer protocol.
					Arrays.fill(tagBuf, (byte)0);
					Arrays.fill(hdrBuf, (byte)0);
					Arrays.fill(nonceBuf, (byte)0);
					throw new IOException("Invalid zero-length non-last chunk");
				}
				// Update state and signal EOF
				expectedSeq++;
				reachedLast = true;

				// Wipe transient buffers
				Arrays.fill(tagBuf, (byte)0);
				Arrays.fill(hdrBuf, (byte)0);
				Arrays.fill(nonceBuf, (byte)0);

				return false; // no plaintext to expose; callers will see EOF (-1)
			}

			// Decrypt in place: ciphertext buffer becomes plaintext window
			xor(cipher, KS_LABEL, nonceBuf, COUNTER_START, ctBuf, 0, len, ctBuf, 0, ksTmp, counterStride); // in-place

			dataSize += len;

			// Update state: expose plaintext window over ctBuf
			pos = 0;
			plainLen = len;
			expectedSeq++;
			reachedLast = (flags & FLAG_LAST) != 0;

			// Wipe transient buffer
			Arrays.fill(tagBuf,   (byte)0);
			Arrays.fill(hdrBuf,   (byte)0);
			Arrays.fill(nonceBuf, (byte)0);

			return true;
		}

		// Grow ciphertext buffer if a larger ptLen is encountered (when maxChunkSize <= 0)
		private void ensureCtCapacity(int len) {
			if (ctBuf.length < len) {
				byte[] old = ctBuf;
				ctBuf = new byte[len];
				// Wipe old contents to avoid leaving plaintext/ciphertext residues in heap
				Arrays.fill(old, (byte)0);
			}
		}

		@Override public void close() throws IOException {
			try {
				in.close();
			} finally {
				try { cipher.destroy(); } catch (Throwable ignore) {}
				try {
					if (ctBuf != null) Arrays.fill(ctBuf, (byte)0);
					plainLen = 0;
					pos = 0;
				} catch (Throwable ignore) {}
				try { if (macKeyPrime != null) Arrays.fill(macKeyPrime, (byte)0); } catch (Throwable ignore) {}
				try { if (nonceBase16 != null) Arrays.fill(nonceBase16, (byte)0); } catch (Throwable ignore) {}
				try { Arrays.fill(ksTmp, 0L); } catch (Throwable ignore) {}
				try { Arrays.fill(blockTmp, (byte)0); } catch (Throwable ignore) {}
				if (statsEnabled) {
					TransferStats.showStatistics(System.nanoTime() - time, dataSize);
				}
			}
		}
	}
}