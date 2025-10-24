package com.github.erqr.encryption512;

/**
 * Contract for stream ciphers emitting 128-byte logical blocks.
 * - label: exactly 8 bytes (domain separation)
 * - nonce: exactly 24 bytes
 * - outWords: length >= 16 (128 bytes as 16 little-endian 64-bit words)
 * Endianness: the byte[] and long[] variants must match such that the least-significant
 * byte of each long corresponds to the first keystream byte of that 8-byte group.
 *
 * Thread-safety: implementations may not be thread-safe; use one instance per stream/session.
 */
interface StreamCipher {
	int counterStride();
	void destroy();
	void generateKeystreamBlock(byte[] label, byte[] nonce, long counter, long[] outWords);
	void generateKeystreamBlock(byte[] label, byte[] nonce, long counter, byte[] out, int outOff, long[] tmpWords);
}