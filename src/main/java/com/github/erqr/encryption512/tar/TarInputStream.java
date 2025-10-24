package com.github.erqr.encryption512.tar;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * TarInputStream with support for:
 * - PAX ('x') for the next entry: path, mode, uid, gid, uname, gname, size, mtime and SHA256.
 * - Global PAX ('g') is intentionally ignored by this reader (the extractor drains 'g' entries)
 * - GNU LongName ('L') for the next entry: long name.
 * - USTAR name/prefix (path reconstruction)
 * - SHA-256 verification on extract if present in PAX (copyEntryContents throws on mismatch)
 * - Base-256 (GNU) numbers in numeric header fields (0x80 flag; 0x40 sign; proper sign-extension)
 * - Path normalization and sanitization (removes leading '/', drive letters, resolves '.' and '..')
 */
public class TarInputStream extends FilterInputStream {
	private static final int BUFFER_SIZE = 1 << 16; // 64 KiB
	private static final int BLOCK_SIZE  = 512;

	private static final long MAX_PAX_SIZE     = 1L << 20;   // 1 MiB
	private static final long MAX_GNU_LONGNAME = 4L << 20;   // 4 MiB

	private static final Pattern MULTI_SLASH = Pattern.compile("/{2,}");

	private static final byte[] USTAR_MAGIC = "ustar\0".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] USTAR_VER   = "00".getBytes(StandardCharsets.US_ASCII);

	private final byte[] blockBuffer = new byte[BLOCK_SIZE];

	// Reusable buffers to avoid per-call allocations
	private final byte[] drainBuffer = new byte[BUFFER_SIZE];
	private final byte[] copyBuffer  = new byte[BUFFER_SIZE];

	private TarEntry currentEntry;
	private long entryBytesRead = 0;

	private Map<String, String> pendingPax = null;
	private String pendingLongName = null;

	public TarInputStream(InputStream in) {
		super(in);
	}

	public TarEntry getNextEntry() throws IOException {
		if (currentEntry != null) {
			skipToNextEntry();
			currentEntry = null;
		}

		while (true) {
			if (readBlock() == -1) {
				return null;
			}

			if (isEmptyBlock(blockBuffer)) {
				return null; // end of TAR file
			}

			TarEntry e = readHeader();
			entryBytesRead = 0;

			if (e.getTypeFlag() == 'x') {
				// PAX header for the next entry (defensive size limit)
				if (e.getSize() > MAX_PAX_SIZE) {
					throw new IOException("Refusing to read oversized PAX payload (" + e.getSize() + " bytes)");
				}
				currentEntry = e;
				ByteArrayOutputStream baos = new ByteArrayOutputStream((int) e.getSize());
				copyEntryContents(baos); // reads exactly e.getSize()
				skipToNextEntry();       // skip padding
				byte[] payload = baos.toByteArray();
				pendingPax = parsePaxPayload(payload);
				currentEntry = null;
				continue;
			}

			if (e.getTypeFlag() == 'g') {
				// Global PAX for subsequent entries: intentionally ignored by this reader.
				if (e.getSize() > MAX_PAX_SIZE) {
					throw new IOException("Refusing to read oversized Global PAX payload (" + e.getSize() + " bytes)");
				}
				currentEntry = e;
				ByteArrayOutputStream baos = new ByteArrayOutputStream((int) e.getSize());
				copyEntryContents(baos); // read exactly e.getSize()
				skipToNextEntry();       // skip padding
				currentEntry = null;
				continue;
			}

			if (e.getTypeFlag() == 'L') {
				// GNU LongName for the next entry (defensive size limit)
				if (e.getSize() > MAX_GNU_LONGNAME) {
					throw new IOException("Refusing to read oversized GNU LongName payload (" + e.getSize() + " bytes)");
				}
				currentEntry = e;
				ByteArrayOutputStream baos = new ByteArrayOutputStream((int) e.getSize());
				copyEntryContents(baos);
				skipToNextEntry();
				byte[] payload = baos.toByteArray();
				// Remove trailing NUL(s)
				int end = payload.length;
				while (end > 0 && payload[end - 1] == 0) end--;
				pendingLongName = toUtf8String(payload, 0, end);
				currentEntry = null;
				continue;
			}

			// Apply pending PAX and/or GNU LongName (PAX 'path' has priority)
			if (pendingPax != null) {
				String p = pendingPax.get("path");
				boolean hadPath = p != null && !p.isEmpty();
				if (hadPath) e.setName(p);

				String sha = pendingPax.get("SHA256");
				if (sha != null && sha.length() > 0) e.setExpectedSha256(sha);

				String paxMode = pendingPax.get("mode");
				if (paxMode != null && paxMode.length() > 0) {
					e.setMode(parsePaxMode(paxMode, e.isDirectory()));
				}
				String sUid = pendingPax.get("uid");
				if (sUid != null && !sUid.isEmpty()) {
					e.setUidString(sUid); // preserve raw PAX
				}
				String sGid = pendingPax.get("gid");
				if (sGid != null && !sGid.isEmpty()) {
					e.setGidString(sGid); // preserve raw PAX
				}
				String u = pendingPax.get("uname");
				if (u != null) e.setUname(u);
				String g = pendingPax.get("gname");
				if (g != null) e.setGname(g);

				// Apply 'size' from PAX if present (decimal)
				String sSize = pendingPax.get("size");
				if (sSize != null && !sSize.isEmpty()) {
					try {
						long paxSize = Long.parseLong(sSize.trim());
						if (paxSize >= 0) e.setSize(paxSize);
					} catch (NumberFormatException ignore) {
						// ignore invalid PAX size
					}
				}

				// Apply 'mtime' from PAX if present (seconds[.fraction] -> ms)
				String sMtime = pendingPax.get("mtime");
				if (sMtime != null && !sMtime.isEmpty()) {
					long mtMillis = parsePaxMtimeMillis(sMtime);
					e.setModTime(mtMillis);
				}

				// Do not discard GNU LongName when PAX lacks 'path'
				if (!hadPath && pendingLongName != null && !pendingLongName.isEmpty()) {
					e.setName(pendingLongName);
				}

				// Consume both for this "next entry" only
				pendingPax = null;
				pendingLongName = null;
			} else if (pendingLongName != null) {
				// If no PAX, apply GNU LongName
				e.setName(pendingLongName);
				pendingLongName = null;
			}

			// Guarantee: name is always relative (no leading slash, no drive, no //, resolves . and ..)
			e.setName(sanitizeToRelative(e.getName()));
			if (e.isDirectory() && !e.getName().endsWith("/")) {
				e.setName(e.getName() + "/");
			}

			// Guarantee zero-size for directories regardless of PAX 'size' (defensive)
			if (e.isDirectory()) {
				e.setSize(0L);
			}

			currentEntry = e;
			return currentEntry;
		}
	}

	// Public helper to skip current entry without hashing (payload + padding)
	public void skipEntry() throws IOException {
		if (currentEntry == null) return;
		skipToNextEntry();
		currentEntry = null;
		entryBytesRead = 0;
	}

	// 'mode' can be octal (e.g., "0755") or decimal. On failure, fallback to 0755/0644 by type
	private int parsePaxMode(String v, boolean isDir) {
		try {
			String s = v.trim();
			boolean octal = true;
			for (int i = 0; i < s.length(); i++) {
				char c = s.charAt(i);
				if (c < '0' || c > '7') { octal = false; break; }
			}
			int m = octal ? Integer.parseInt(s, 8) : Integer.parseInt(s);
			return m & 07777;
		} catch (Exception ex) {
			return isDir ? 0755 : 0644;
		}
	}

	private static String toUnixSeparators(String p) {
		return p.replace('\\', '/');
	}

	private static String normalizePath(String p) {
		if (p == null || p.length() == 0) return "";
		String s = toUnixSeparators(p);
		while (s.startsWith("./")) s = s.substring(2);
		s = MULTI_SLASH.matcher(s).replaceAll("/");
		return s;
	}

	// Resolve '.' and '..' and collapse to a safe relative path (no leading '/', no drive)
	private static String sanitizeToRelative(String p) {
		String s = normalizePath(p);
		// Remove Windows drive (e.g., C:/)
		if (s.length() >= 2 && Character.isLetter(s.charAt(0)) && s.charAt(1) == ':') {
			s = s.substring(2);
		}
		// Remove leading slashes so it doesn't become absolute inside the TAR
		while (s.startsWith("/")) s = s.substring(1);
		s = MULTI_SLASH.matcher(s).replaceAll("/");

		// Resolve '.' and '..'
		String[] parts = s.split("/");
		Deque<String> stack = new ArrayDeque<String>();
		for (int i = 0; i < parts.length; i++) {
			String part = parts[i];
			if (part.length() == 0 || ".".equals(part)) {
				continue; // skip
			}
			if ("..".equals(part)) {
				// Don't go above root: ignore extra ..
				if (!stack.isEmpty()) stack.removeLast();
				continue;
			}
			stack.addLast(part);
		}

		if (stack.isEmpty()) return "";
		StringBuilder out = new StringBuilder();
		Iterator<String> it = stack.iterator();
		while (it.hasNext()) {
			out.append(it.next());
			if (it.hasNext()) out.append('/');
		}
		return out.toString();
	}

	public void copyEntryContents(OutputStream out) throws IOException {
		MessageDigest md = null;
		String expected = (currentEntry != null) ? currentEntry.getExpectedSha256() : null;
		if (expected != null && expected.length() > 0) {
			try { md = MessageDigest.getInstance("SHA-256"); } catch (Exception ignore) {}
		}

		byte[] buffer = copyBuffer;
		int count;
		while ((count = read(buffer, 0, buffer.length)) != -1) {
			if (count == 0) {
				// Avoid busy-spin on streams that return 0 without blocking
				continue;
			}
			out.write(buffer, 0, count);
			if (md != null) md.update(buffer, 0, count);
		}

		if (md != null) {
			String got = toHex(md.digest());
			if (!got.equalsIgnoreCase(expected)) {
				throw new IOException("Entry SHA-256 mismatch (expected=" + expected + ", got=" + got + ")");
			}
		}
	}

	@Override
	public int read(byte[] b) throws IOException {
		return read(b, 0, b.length);
	}

	// Signal truncated payload with EOFException if underlying stream ends before entry.size
	public int read(byte[] b, int off, int len) throws IOException {
		if (currentEntry == null) {
			return -1;
		}

		long remaining = currentEntry.getSize() - entryBytesRead;
		if (remaining <= 0) {
			return -1;
		}

		int toRead = (int) Math.min((long) len, remaining);
		int bytesRead = super.read(b, off, toRead);

		if (bytesRead == -1 && remaining > 0) {
			throw new EOFException("Truncated entry payload (read " + entryBytesRead + " of " + currentEntry.getSize() + " bytes)");
		}
		if (bytesRead == 0) {
			// Defensive: handle non-progressing streams
			int one = super.read();
			if (one == -1) {
				throw new EOFException("Truncated entry payload (read " + entryBytesRead + " of " + currentEntry.getSize() + " bytes)");
			}
			b[off] = (byte) one;
			bytesRead = 1;
		}

		if (bytesRead > 0) {
			entryBytesRead += bytesRead;
		}
		return bytesRead;
	}

	private void skipToNextEntry() throws IOException {
		long remaining = currentEntry.getSize() - entryBytesRead;
		// Drain the rest of the payload
		drain(remaining);
		// Skip padding up to the next 512 block
		long padding = (BLOCK_SIZE - (currentEntry.getSize() % BLOCK_SIZE)) % BLOCK_SIZE;
		drain(padding);
	}

	// Reuse buffer; avoid allocating per call
	private void drain(long n) throws IOException {
		long toGo = n;
		while (toGo > 0) {
			int chunk = (int) Math.min(drainBuffer.length, toGo);
			int r = in.read(drainBuffer, 0, chunk);
			if (r == -1) {
				throw new EOFException("Truncated TAR stream (missing " + toGo + " bytes)");
			}
			if (r == 0) {
				// Defensive: handle non-progressing streams
				int one = in.read();
				if (one == -1) {
					throw new EOFException("Truncated TAR stream (missing " + toGo + " bytes)");
				}
				toGo -= 1;
				continue;
			}
			toGo -= r;
		}
	}

	// Throw on partial header (truncated)
	private int readBlock() throws IOException {
		int totalRead = 0;
		while (totalRead < BLOCK_SIZE) {
			int read = in.read(blockBuffer, totalRead, BLOCK_SIZE - totalRead);
			if (read == -1) {
				if (totalRead > 0 && totalRead < BLOCK_SIZE) {
					throw new IOException("Truncated TAR header (" + totalRead + " of " + BLOCK_SIZE + " bytes)");
				}
				return totalRead > 0 ? totalRead : -1;
			}
			if (read == 0) {
				// Defensive: handle non-progressing streams
				int one = in.read();
				if (one == -1) {
					if (totalRead > 0) {
						throw new IOException("Truncated TAR header (" + totalRead + " of " + BLOCK_SIZE + " bytes)");
					}
					return -1;
				}
				blockBuffer[totalRead++] = (byte) one;
				continue;
			}
			totalRead += read;
		}
		return totalRead;
	}

	private boolean isEmptyBlock(byte[] block) {
		int i = 0;
		int len = block.length;
		// Fast check 8 bytes at a time
		while (i + 8 <= len) {
			long w =  (block[i] & 0xFFL)
				| (block[i + 1] & 0xFFL) <<  8
				| (block[i + 2] & 0xFFL) << 16
				| (block[i + 3] & 0xFFL) << 24
				| (block[i + 4] & 0xFFL) << 32
				| (block[i + 5] & 0xFFL) << 40
				| (block[i + 6] & 0xFFL) << 48
				| (block[i + 7] & 0xFFL) << 56;
			if (w != 0L) return false;
			i += 8;
		}
		for (; i < len; i++) {
			if (block[i] != 0) return false;
		}
		return true;
	}

	private TarEntry readHeader() throws IOException {
		// Validate header checksum before parsing fields
		validateHeaderChecksum(blockBuffer);

		// Check USTAR magic/version before using prefix
		boolean isUstar = false;
		try {
			isUstar = equalsRange(blockBuffer, 257, USTAR_MAGIC)
				   && equalsRange(blockBuffer, 263, USTAR_VER);
		} catch (Throwable ignore) {}

		String name = readString(blockBuffer, 0, 100);
		String prefix = isUstar ? readString(blockBuffer, 345, 155) : "";
		String path = prefix.length() == 0 ? name : (prefix + "/" + name);

		TarEntry entry = new TarEntry(path);

		// Mode
		long mode = readNumeric(blockBuffer, 100, 8);
		entry.setMode((int) (mode & 07777));

		// uid/gid
		long uid = readNumeric(blockBuffer, 108, 8);
		long gid = readNumeric(blockBuffer, 116, 8);
		// Preserve as string only if PAX did not set them
		if (entry.getUidString() == null) entry.setUidString(Long.toString(Math.max(0L, uid)));
		if (entry.getGidString() == null) entry.setGidString(Long.toString(Math.max(0L, gid)));

		// Size
		long size = readNumeric(blockBuffer, 124, 12);
		if (size < 0) {
			throw new IOException("Negative size in TAR header");
		}
		entry.setSize(size);

		// Mod time
		long modTime = readNumeric(blockBuffer, 136, 12);
		entry.setModTime(modTime * 1000);

		// Type flag (some writers use NUL)
		byte typeFlag = blockBuffer[156];
		if (typeFlag == 0) typeFlag = '0'; // normalize NUL to '0' for consistency
		entry.setTypeFlag(typeFlag);

		// uname/gname
		String uname = readString(blockBuffer, 265, 32);
		String gname = readString(blockBuffer, 297, 32);
		if (uname != null && !uname.isEmpty()) entry.setUname(uname);
		if (gname != null && !gname.isEmpty()) entry.setGname(gname);

		// Some writers use typeflag '0' and only the trailing '/' for directories.
		boolean isDir = (typeFlag == '5') || (typeFlag == '0' && path.endsWith("/"));
		entry.setDirectory(isDir);

		return entry;
	}

	private String readString(byte[] buffer, int offset, int maxLength) {
		int length = 0;
		for (int i = 0; i < maxLength; i++) {
			if (buffer[offset + i] == 0) break;
			length++;
		}
		return toUtf8String(buffer, offset, length);
	}

	private long readNumeric(byte[] buffer, int offset, int length) throws IOException {
		int first = buffer[offset] & 0xFF;
		if ((first & 0x80) != 0) {
			// GNU base-256: clear 0x80 marker, then interpret remaining as two's complement
			int fb = first & 0x7F;
			boolean negative = (fb & 0x40) != 0; // sign bit after clearing 0x80
			long val = negative ? -1L : 0L;      // sign-extend across 64 bits
			for (int i = 0; i < length; i++) {
				int b = buffer[offset + i] & 0xFF;
				if (i == 0) b &= 0x7F; // clear base-256 marker bit
				val = (val << 8) | b;
			}
			return val;
		}
		// ASCII octal (fallback to decimal on some malformed headers)
		String s = readString(buffer, offset, length).trim();
		if (s.isEmpty()) return 0L;
		try { return Long.parseLong(s, 8); }
		catch (NumberFormatException nfe) {
			try { return Long.parseLong(s); }
			catch (NumberFormatException nfe2) {
				throw new IOException("Invalid numeric field in TAR header: '" + s + "'");
			}
		}
	}

	@Override
	public void close() throws IOException {
		try {
			super.close();
		} finally {
			// Best-effort zeroization of reusable buffers
			Arrays.fill(drainBuffer, (byte) 0);
			Arrays.fill(copyBuffer,  (byte) 0);
		}
	}

	private static Map<String, String> parsePaxPayload(byte[] data) throws IOException {
		// PAX keys/values are interpreted as UTF-8 (POSIX PAX).
		Map<String, String> map = new LinkedHashMap<String, String>();
		int i = 0;
		while (i < data.length) {
			int j = i;
			while (j < data.length && data[j] != ' ') j++;
			if (j >= data.length) break;

			int len;
			try {
				len = Integer.parseInt(new String(data, i, j - i, StandardCharsets.US_ASCII).trim());
			} catch (NumberFormatException nfe) {
				throw new IOException("Invalid PAX record length");
			}
			if (len < 3) { // minimal sane record: "1 k=v\n" is impossible; enforce a tiny floor
				throw new IOException("Invalid PAX record length");
			}
			int recStart = j + 1;
			int recEnd = i + len; // exclusive
			if (recEnd > data.length) throw new IOException("Truncated PAX record");
			int eq = -1;
			for (int k = recStart; k < recEnd; k++) {
				if (data[k] == '=') { eq = k; break; }
			}
			if (eq == -1) { i = recEnd; continue; }

			int valEnd = recEnd - 1;
			// Accept LF and optional CR (some tools may emit CRLF)
			if (valEnd >= recStart && data[valEnd] == '\n') valEnd--;
			if (valEnd >= recStart && data[valEnd] == '\r') valEnd--;
			String key   = new String(data, recStart, eq - recStart, StandardCharsets.UTF_8);
			String value = new String(data, eq + 1, (valEnd - (eq + 1) + 1), StandardCharsets.UTF_8);
			map.put(key, value);

			i = recEnd;
		}
		return map;
	}

	private static boolean equalsRange(byte[] a, int off, byte[] b) {
		if (off < 0 || off + b.length > a.length) return false;
		for (int i = 0; i < b.length; i++) {
			if (a[off + i] != b[i]) return false;
		}
		return true;
	}

	private static String toHex(byte[] b) {
		char[] out = new char[b.length * 2];
		final char[] HEX = "0123456789abcdef".toCharArray();
		for (int i = 0, j = 0; i < b.length; i++) {
			int v = b[i] & 0xFF;
			out[j++] = HEX[v >>> 4];
			out[j++] = HEX[v & 0x0F];
		}
		return new String(out);
	}

	private static String toUtf8String(byte[] b, int off, int len) {
		return new String(b, off, len, StandardCharsets.UTF_8);
	}

	// Helper: parse ASCII-octal field used by TAR header checksum
	private long parseOctalAsciiField(byte[] buffer, int offset, int length) throws IOException {
		int end = offset + length;
		int i = offset;
		// Skip leading NULs and spaces
		while (i < end && (buffer[i] == 0 || buffer[i] == (byte) ' ')) i++;
		int j = i;
		// Collect octal digits only
		while (j < end) {
			int b = buffer[j] & 0xFF;
			if (b < '0' || b > '7') break;
			j++;
		}
		if (j == i) return 0L; // empty -> 0
		try {
			return Long.parseLong(new String(buffer, i, j - i, StandardCharsets.US_ASCII), 8);
		} catch (Exception ex) {
			throw new IOException("Invalid TAR header checksum field");
		}
	}

	// Validate TAR header checksum (two accepted conventions):
	// - Variant A: sum all bytes with the checksum field treated as spaces (0x20) [POSIX standard]
	// - Variant B: sum all bytes with the checksum field treated as NULs (0x00)  [some legacy writers]
	private void validateHeaderChecksum(byte[] header) throws IOException {
		long stored = parseOctalAsciiField(header, 148, 8);

		// Variant A: treat checksum field as spaces (standard)
		long sumSpaces = 0L;
		for (int i = 0; i < BLOCK_SIZE; i++) {
			int v = header[i] & 0xFF;
			if (i >= 148 && i < 156) v = 0x20;
			sumSpaces += v;
		}

		// Variant B: treat checksum field as NULs (some writers)
		long sumNuls = 0L;
		for (int i = 0; i < BLOCK_SIZE; i++) {
			int v = header[i] & 0xFF;
			if (i >= 148 && i < 156) v = 0x00;
			sumNuls += v;
		}

		if (stored != sumSpaces && stored != sumNuls) {
			throw new IOException("Invalid TAR header checksum (stored=" + stored +
								  ", computed=" + sumSpaces + " or " + sumNuls + ")");
		}
	}

	/**
	 * Parses a POSIX PAX extended header "mtime" value and converts it to
	 * milliseconds since the Unix epoch (1970-01-01T00:00:00Z).
	 *
	 * Format:
	 * - A signed decimal number of seconds, optionally followed by a fractional
	 *   component after a dot. Examples:
	 *   - "1702162741"            -> 1702162741000 ms
	 *   - "1702162741.987654321"  -> 1702162741987 ms (fraction truncated to ms)
	 *   - "+42.1"                 -> 42100 ms
	 *   - "-1.5"                  -> -1500 ms
	 *
	 * Rules:
	 * - Leading/trailing whitespace is ignored.
	 * - An optional leading '+' or '-' sign is supported.
	 * - The fractional part is truncated (not rounded) to millisecond precision.
	 * - On parse failure, this method returns 0L.
	 *
	 * Notes:
	 * - The value represents UTC seconds since the epoch; no time zone conversion is applied.
	 * - Extremely large absolute values may overflow when converting to milliseconds;
	 *   such cases are caught and result in 0L.
	 *
	 * @param v the raw PAX mtime string (e.g., "1234567890.123456789")
	 * @return the corresponding milliseconds since the Unix epoch; 0L on parse failure
	 */
	private long parsePaxMtimeMillis(String v) {
		try {
			String s = v.trim();
			boolean neg = false;
			if (s.startsWith("-")) { neg = true; s = s.substring(1); }
			else if (s.startsWith("+")) { s = s.substring(1); }

			int dot = s.indexOf('.');
			String secStr = (dot >= 0) ? s.substring(0, dot) : s;
			String frac   = (dot >= 0) ? s.substring(dot + 1) : "";

			long sec = secStr.isEmpty() ? 0L : Long.parseLong(secStr);

			// Normalize fractional seconds to milliseconds (truncate beyond 3 digits)
			int ms = 0;
			if (!frac.isEmpty()) {
				String msStr = (frac + "000").substring(0, 3);
				ms = Integer.parseInt(msStr);
			}

			long millis = Math.addExact(Math.multiplyExact(sec, 1000L), ms);
			return neg ? -millis : millis;
		} catch (Exception ignore) {
			return 0L;
		}
	}
}