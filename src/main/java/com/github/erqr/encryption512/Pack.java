package com.github.erqr.encryption512;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

public final class Pack {
	// Prevent instantiation
	private Pack() {}

	// Efficient little-endian accessors over byte[] using VarHandle (Java 9+).
	private static final VarHandle INT_LE  = MethodHandles.byteArrayViewVarHandle(int[].class,  ByteOrder.LITTLE_ENDIAN);
	private static final VarHandle LONG_LE = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

	// 32-bit little-endian load/store
	public static int getLE32(final byte[] b, final int off) {
		return (int) INT_LE.get(b, off);
	}
	public static void putLE32(final byte[] b, final int off, final int v) {
		INT_LE.set(b, off, v);
	}
	public static void intToLittleEndian(final int value, final byte[] dest, final int off) {
		INT_LE.set(dest, off, value);
	}
	public static void intToLittleEndian(final int[] values, final byte[] dest, final int off) {
		for (int i = 0, p = off; i < values.length; i++, p += 4) {
			INT_LE.set(dest, p, values[i]);
		}
	}

	// 64-bit little-endian load/store
	public static long getLE64(final byte[] b, final int off) {
		return (long) LONG_LE.get(b, off);
	}
	public static void putLE64(final byte[] b, final int off, final long v) {
		LONG_LE.set(b, off, v);
	}
	public static void littleEndianToLong(final byte[] src, final int off, final long[] dest) {
		for (int i = 0, p = off; i < dest.length; i++, p += 8) {
			dest[i] = (long) LONG_LE.get(src, p);
		}
	}
	public static void longToLittleEndian(final long[] src, final byte[] dest, final int off) {
		for (int i = 0, p = off; i < src.length; i++, p += 8) {
			LONG_LE.set(dest, p, src[i]);
		}
	}
}