package com.github.erqr.encryption512.tar;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * TarOutputStream with support for:
 * - PAX (always): path=<full path>, mode=<octal>, uid/gid (decimals), uname/gname (strings), size (decimal), mtime (seconds), SHA256=<hex> (for files)
 *   (A defensive upper bound may be applied to the generated PAX payload size)
 * - USTAR name/prefix when it fits (up to 255 bytes)
 * - GNU LongName ('L') when it does NOT fit in USTAR.
 * - Optional BaseDir to resolve relative paths.
 * - Automatic emission of parent directory entries.
 * - Base-256 (GNU) numbers when it doesn't fit in octal.
 * - Per-entry payload size validation.
 * - Path sanitization: resolves '.' and '..' and prevents absolute/drive-absolute paths.
 * - Strict write mode: writes outside an open entry throw (strict behavior is always enforced)
 *   This prevents accidental TAR corruption.
 *
 * Notes on uid/gid:
 * - PAX "uid"/"gid" are preserved as decimal strings. The classic USTAR numeric fields.
 *   are populated only when the values fit into a signed 64-bit long; otherwise 0 is written.
 *   and readers should use PAX (preferred) to obtain the exact values.
 */
public class TarOutputStream extends FilterOutputStream {
	private static final int BUFFER_SIZE      = 1 << 16; // 64 KiB
	private static final int BLOCK_SIZE       = 512;
	private static final int NAME_FIELD_LEN   = 100;
	private static final int PREFIX_FIELD_LEN = 155;

	private final byte[] blockBuffer         = new byte[BLOCK_SIZE];
	private static final byte[] ZERO_BLOCK   = new byte[BLOCK_SIZE];
	private static final byte[] EOF_BLOCKS   = new byte[BLOCK_SIZE * 2];
	private static final Pattern MULTI_SLASH = Pattern.compile("/{2,}");
	private static final byte[] USTAR_MAGIC  = "ustar\0".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] USTAR_VER    = "00".getBytes(StandardCharsets.US_ASCII);
	private static final String PAX_DIR = "PaxHeaders/";
	private static final int MAX_PAX_PAYLOAD = 1 << 20; // 1 MiB (defensive cap)

	// Control of the current entry's payload
	private long currentSize       = 0;
	private long expectedEntrySize = 0;
	private boolean entryOpen      = false;
	private TarEntry openEntry     = null;

	private File baseDir; // root to relativize paths
	private final Set<String> emittedDirs = new HashSet<String>(); // directories already written ("dir/sub/")

	public TarOutputStream(OutputStream out) {
		super(out);
	}

	/**
	 * Defines the root to compute relative paths inside the TAR.
	 * Example: baseDir = /home/user/project; file = /home/user/project/src/A.java
	 * path in TAR => "src/A.java"
	 * If the source path equals baseDir, the entry path falls back to the source basename
	 * (not "/"), preserving a safe relative path inside the TAR.
	 */
	public void setBaseDir(File baseDir) throws IOException {
		if (baseDir == null) {
			this.baseDir = null;
			return;
		}
		this.baseDir = baseDir.getCanonicalFile();
	}

	public void putNextEntry(TarEntry entry) throws IOException {
		// Auto-close a fully written previous entry; refuse if sizes don't match (avoid corrupting the archive)
		if (entryOpen) {
			if (currentSize != expectedEntrySize) {
				String prev = (openEntry != null ? openEntry.getName() : "?");
				throw new IOException("Previous entry not closed or size mismatch for '" + prev + "'");
			}
			closeEntry();
		}

		// Resolve full path for the TAR
		String fullPath = resolveFullPath(entry); // relative, with '/'
		if (fullPath.isEmpty()) {
			throw new IOException("Refusing to write an entry with an empty path");
		}

		// Adjust directories
		if (entry.isDirectory() && !fullPath.endsWith("/")) {
			fullPath = fullPath + "/";
		}

		// 0) Ensure parent directories exist in the TAR (type '5' entries)
		ensureParentDirsWritten(fullPath, entry.getModTime().getTime(), entry.getSourceFile());

		// 1) Always PAX with full path (+ SHA256 for files, + common metadata)
		Map<String, String> pax = new LinkedHashMap<String, String>();
		pax.put("path", fullPath);

		// mode in octal (e.g., 0755) for compatibility
		int mode = entry.getMode() & 07777;
		pax.put("mode", String.format("%o", mode));

		// uid/gid (decimals) and uname/gname (strings) when we have meaningful values
		if (entry.getUidString() != null && !entry.getUidString().isEmpty()) {
			pax.put("uid", entry.getUidString());
		}
		if (entry.getGidString() != null && !entry.getGidString().isEmpty()) {
			pax.put("gid", entry.getGidString());
		}
		if (entry.getUname() != null && !entry.getUname().isEmpty()) pax.put("uname", entry.getUname());
		if (entry.getGname() != null && !entry.getGname().isEmpty()) pax.put("gname", entry.getGname());

		// Include common fields for better compatibility (decimal values)
		if (!entry.isDirectory()) {
			pax.put("size", Long.toString(entry.getSize())); // decimal
		}

		// mtime PAX (seconds[.fraction])
		pax.put("mtime", formatPaxMtime(entry.getModTime().getTime()));

		if (!entry.isDirectory()) {
			String sha = entry.getExpectedSha256();
			if (sha == null || sha.length() == 0) {
				File src = entry.getSourceFile();
				if (src != null && src.isFile()) {
					try { sha = sha256Hex(src); } catch (Exception ignore) {}
				}
			}
			if (sha != null && sha.length() > 0) {
				pax.put("SHA256", sha);
			}
		}

		byte[] paxPayload = buildPaxPayload(pax);
		if (paxPayload.length > MAX_PAX_PAYLOAD) {
			throw new IOException("Refusing to emit oversized PAX payload (" + paxPayload.length + " bytes)");
		}

		// PAX header ('x') for the next entry
		TarEntry paxEntry = new TarEntry(PAX_DIR + safeBaseName(fullPath));
		paxEntry.setDirectory(false);
		paxEntry.setTypeFlag((byte) 'x');
		paxEntry.setSize(paxPayload.length);
		paxEntry.setModTime(entry.getModTime().getTime());
		writeHeaderBlock(paxEntry, false, null);
		write(paxPayload, 0, paxPayload.length);
		closeEntry(); // padding

		// 2) Compatibility: USTAR name/prefix; if it doesn't fit, GNU LongName ('L')
		UstarFields uf = splitUstarFields(fullPath, entry.isDirectory());
		if (!uf.fits) {
			// GNU LongName payload: full path UTF-8 + trailing NUL
			byte[] nameBytes = utf8Bytes(fullPath);
			byte[] payload = new byte[nameBytes.length + 1];
			System.arraycopy(nameBytes, 0, payload, 0, nameBytes.length);
			payload[payload.length - 1] = 0; // NUL terminator

			TarEntry longName = new TarEntry("././@LongLink");
			longName.setDirectory(false);
			longName.setTypeFlag((byte) 'L');
			longName.setSize(payload.length);
			longName.setModTime(entry.getModTime().getTime());
			writeHeaderBlock(longName, false, null);
			write(payload, 0, payload.length);
			closeEntry(); // padding
		}

		// Note: when GNU LongName ('L') is emitted, the "real" header's name may contain
		// a truncated basename for compatibility. Readers will use the payload of 'L' anyway.

		// 3) Actual header (file/directory) with USTAR
		TarEntry real = new TarEntry(fullPath);
		real.setDirectory(entry.isDirectory());
		real.setTypeFlag(entry.getTypeFlag());
		real.setSize(entry.isDirectory() ? 0 : entry.getSize());
		real.setModTime(entry.getModTime().getTime());
		real.setMode(entry.getMode());
		real.setUidString(entry.getUidString());
		real.setGidString(entry.getGidString());
		real.setUname(entry.getUname());
		real.setGname(entry.getGname());
		// Use the pre-split USTAR fields to avoid recomputing for long paths
		writeHeaderBlock(real, uf);

		// If it's a directory, auto-close the entry (no payload)
		if (real.isDirectory()) {
			closeEntry();
			// Ensure emitted directory key is normalized with trailing '/'
			String dirKey = sanitizeToRelative(fullPath);
			if (!dirKey.endsWith("/")) dirKey += "/";
			emittedDirs.add(dirKey);
		}
		// For files, the caller will write the payload and then call closeEntry().
	}

	public void closeEntry() throws IOException {
		// If no entry is open, nothing to do (no padding to emit)
		if (!entryOpen) return;

		// Validate the payload size before padding to avoid corrupting the stream on error
		if (currentSize != expectedEntrySize) {
			String entryName = (openEntry != null ? openEntry.getName() : "?");
			throw new IOException("Payload size differs from expected for entry '" +
								  entryName + "' (expected=" + expectedEntrySize + ", written=" + currentSize + ")");
		}

		long pad = (BLOCK_SIZE - (currentSize % BLOCK_SIZE)) % BLOCK_SIZE;
		if (pad > 0) {
			out.write(ZERO_BLOCK, 0, (int) pad);
		}
		currentSize = 0;
		expectedEntrySize = 0;
		entryOpen = false;
		openEntry = null;
	}

	@Override
	public void write(int b) throws IOException {
		if (!entryOpen) {
			throw new IOException("No open entry to write payload bytes");
		}
		if (currentSize + 1 > expectedEntrySize) {
			long remaining = expectedEntrySize - currentSize;
			throw new IOException("Write exceeds declared size of entry '" +
								  (openEntry != null ? openEntry.getName() : "?") +
								  "': trying=1, remaining=" + remaining);
		}
		out.write(b);
		currentSize += 1;
	}

	@Override
	public void write(byte[] b, int off, int len) throws IOException {
		if (!entryOpen) {
			throw new IOException("No open entry to write payload bytes");
		}
		long allowed = expectedEntrySize - currentSize;
		if (len > allowed) {
			throw new IOException("Write exceeds declared size of entry '" +
								  (openEntry != null ? openEntry.getName() : "?") + "': trying=" + len +
								  ", remaining=" + allowed);
		}
		out.write(b, off, len);
		currentSize += len;
	}

	@Override
	public void close() throws IOException {
		if (entryOpen) {
			closeEntry();
		}
		out.write(EOF_BLOCKS);
		out.flush();
		super.close();
	}

	// --------------------- Internals ---------------------

	private void ensureParentDirsWritten(String fullPath, long mtime, File srcFile) throws IOException {
		List<String> parents = parentDirsOf(fullPath);

		// If baseDir is not set but we have a real source file, try to map each logical parent
		// to its real filesystem directory to grab accurate mtimes.
		List<File> absParents = null;
		if (baseDir == null && srcFile != null) {
			absParents = absoluteParentsFromSource(srcFile, fullPath);
		}

		for (int i = 0; i < parents.size(); i++) {
			String dir = parents.get(i);
			if (emittedDirs.contains(dir)) continue;

			long dMtime = mtime;

			if (baseDir != null) {
				File d = new File(baseDir, dir);
				if (d.exists() && d.isDirectory()) {
					dMtime = d.lastModified();
				}
			} else if (absParents != null && i < absParents.size()) {
				File d = absParents.get(i);
				if (d != null && d.exists() && d.isDirectory()) {
					dMtime = d.lastModified();
				}
			}

			writeDirectoryEntry(dir, dMtime);
			emittedDirs.add(dir);
		}
	}

	/**
	 * Given a source file and the logical TAR path, build the list of absolute filesystem
	 * directories corresponding to each logical parent directory in order.
	 * Example:
	 *   srcFile=/home/u/proj/a/b/file.txt, fullPath="a/b/file.txt"
	 *   parents=["a/","a/b/"] -> returns ["/home/u/proj/a", "/home/u/proj/a/b"]
	 * For a directory entry "a/b/", parents are ["a/"] (the directory itself is not included).
	 */
	private List<File> absoluteParentsFromSource(File srcFile, String fullPath) throws IOException {
		String rel = sanitizeToRelative(fullPath);
		List<String> parents = parentDirsOf(rel);
		List<File> out = new ArrayList<File>(parents.size());

		boolean isDir = rel.endsWith("/");
		File base = srcFile.getCanonicalFile();
		// If the entry is a file, start from its parent directory; if it is a directory,
		// start from the directory itself.
		if (!isDir) base = base.getParentFile();

		for (int i = 0; i < parents.size(); i++) {
			int ascend = parents.size() - 1 - i; // 0 -> deepest, N -> higher parents
			if(isDir) ascend++;
			File f = base;
			for (int k = 0; k < ascend && f != null; k++) {
				f = f.getParentFile();
			}
			out.add(f);
		}
		return out;
	}

	private void writeDirectoryEntry(String dirPath, long mtime) throws IOException {
		String d = dirPath.endsWith("/") ? dirPath : (dirPath + "/");

		// PAX for the directory
		Map<String, String> pax = new LinkedHashMap<String, String>();
		pax.put("path", d);
		pax.put("mode", String.format("%o", 0755));
		pax.put("mtime", formatPaxMtime(mtime));

		// uid/gid/uname/gname from the environment (best effort)
		String uname = systemUserName();
		String gname = "group";
		pax.put("uname", uname);
		pax.put("gname", gname);
		// unknown uid/gid: do not include to avoid forcing 0

		byte[] paxPayload = buildPaxPayload(pax);
		if (paxPayload.length > MAX_PAX_PAYLOAD) {
			throw new IOException("Refusing to emit oversized PAX payload (" + paxPayload.length + " bytes)");
		}

		TarEntry paxEntry = new TarEntry(PAX_DIR + safeBaseName(d));
		paxEntry.setDirectory(false);
		paxEntry.setTypeFlag((byte) 'x');
		paxEntry.setSize(paxPayload.length);
		paxEntry.setModTime(mtime);
		writeHeaderBlock(paxEntry, false, null);
		write(paxPayload, 0, paxPayload.length);
		closeEntry();

		// GNU LongName if it doesn't fit in USTAR
		UstarFields uf = splitUstarFields(d, true);
		if (!uf.fits) {
			byte[] nameBytes = utf8Bytes(d);
			byte[] payload = new byte[nameBytes.length + 1];
			System.arraycopy(nameBytes, 0, payload, 0, nameBytes.length);
			payload[payload.length - 1] = 0;

			TarEntry longName = new TarEntry("././@LongLink");
			longName.setDirectory(false);
			longName.setTypeFlag((byte) 'L');
			longName.setSize(payload.length);
			longName.setModTime(mtime);
			writeHeaderBlock(longName, false, null);
			write(payload, 0, payload.length);
			closeEntry();
		}

		TarEntry dirEntry = new TarEntry(d);
		dirEntry.setDirectory(true);
		dirEntry.setTypeFlag((byte) '5');
		dirEntry.setSize(0);
		dirEntry.setModTime(mtime);
		dirEntry.setMode(0755);
		dirEntry.setUname(uname);
		dirEntry.setGname(gname);
		writeHeaderBlock(dirEntry, uf);
		closeEntry(); // No payload for directories
	}

	private static String systemUserName() {
		String u = System.getProperty("user.name");
		return (u != null && !u.isEmpty()) ? u : "user";
	}

	private String resolveFullPath(TarEntry entry) throws IOException {
		// If the name already has '/', assume the caller provided the TAR path
		String name = normalizePath(entry.getName());
		if (name.indexOf('/') >= 0) {
			return sanitizeToRelative(name);
		}

		// Otherwise, try to derive from sourceFile relative to baseDir
		File src = entry.getSourceFile();
		if (src != null) {
			String fUnix;
			try {
				fUnix = toUnixSeparators(src.getCanonicalPath());
			} catch (IOException e) {
				fUnix = toUnixSeparators(src.getPath());
			}

			if (baseDir != null) {
				String b = toUnixSeparators(baseDir.getCanonicalPath());
				String baseUnix = removeTrailingSlash(b);
				if (fUnix.startsWith(baseUnix + "/")) {

					String rel = fUnix.substring(baseUnix.length() + 1);
					rel = sanitizeToRelative(rel);
					// Avoid emitting a top-level "/" entry when src equals baseDir
					if (rel.length() == 0) {
						rel = src.getName();
					}
					if (entry.isDirectory() && !rel.endsWith("/")) rel += "/";
					return rel;
				}
			}

			// No baseDir: NEVER embed the host's absolute path.
			// Stick to the provided name (basename).
			String rel = sanitizeToRelative(name);
			if (rel.length() == 0) rel = src.getName();
			if (entry.isDirectory() && !rel.endsWith("/")) rel += "/";
			return rel;
		}

		// Last resort: use the provided name (never produce an empty path)
		if (entry.isDirectory() && !name.endsWith("/")) name += "/";
		String rel = sanitizeToRelative(name);
		if (rel.length() == 0) rel = "entry";
		return rel;
	}

	private static String removeTrailingSlash(String s) {
		while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
		return s;
	}

	// Overload to avoid recomputing USTAR split when already available
	private void writeHeaderBlock(TarEntry entry, UstarFields preSplit) throws IOException {
		writeHeaderBlockInternal(entry, /*useUstarPath=*/true, /*fullPathForUstar=*/entry.getName(), preSplit);
	}

	// Backward-compatible overload (existing signature)
	private void writeHeaderBlock(TarEntry entry, boolean useUstarPath, String fullPathForUstar) throws IOException {
		writeHeaderBlockInternal(entry, useUstarPath, fullPathForUstar, /*preSplit=*/null);
	}

	// Internal implementation that uses pre-split fields if provided
	private void writeHeaderBlockInternal(TarEntry entry, boolean useUstarPath, String fullPathForUstar,
										  UstarFields preSplit) throws IOException {
		Arrays.fill(blockBuffer, (byte) 0);

		String pathForHeader = normalizePath(entry.getName());
		if (entry.isDirectory() && !pathForHeader.endsWith("/")) pathForHeader += "/";

		byte[] nameBytes;
		byte[] prefixBytes = new byte[0];

		if (useUstarPath && fullPathForUstar != null) {
			// Prefer provided pre-split fields to avoid recomputing for long paths
			UstarFields uf = (preSplit != null) ? preSplit : splitUstarFields(fullPathForUstar, entry.isDirectory());
			nameBytes   = uf.name;     // <= 100 bytes (or truncated)
			prefixBytes = uf.prefix;   // <= 155 bytes (or empty)
		} else {
			// For special headers:
			if (entry.getTypeFlag() == 'L') {
				// GNU LongName has a fixed name
				nameBytes = truncateUtf8ToBytes("././@LongLink", NAME_FIELD_LEN);
			} else if (entry.getTypeFlag() == 'x') {
				// PAX should keep "PaxHeaders/<basename>" (do not reduce to plain basename)
				nameBytes = truncateUtf8ToBytes(pathForHeader, NAME_FIELD_LEN);
			} else {
				// Conservative fallback
				String base = safeBaseName(pathForHeader);
				nameBytes = truncateUtf8ToBytes(base, NAME_FIELD_LEN);
			}
		}

		// name field (0..99)
		System.arraycopy(nameBytes, 0, blockBuffer, 0, nameBytes.length);

		// Mode (octal or base-256)
		int mode = entry.getMode();
		if (mode == 0) mode = entry.isDirectory() ? 0755 : 0644;
		writeNumeric(blockBuffer, 100, 8, mode);

		// uid/gid
		// Coerce uid/gid for USTAR numeric fields only if they fit in long.
		// If they don't, write 0 and rely on PAX to carry the exact value.
		long uidNum = 0L, gidNum = 0L;
		Long uidParsed = parseDecimalToLongSafe(entry.getUidString());
		Long gidParsed = parseDecimalToLongSafe(entry.getGidString());
		if (uidParsed != null) uidNum = uidParsed;
		if (gidParsed != null) gidNum = gidParsed;

		writeNumeric(blockBuffer, 108, 8, uidNum);
		writeNumeric(blockBuffer, 116, 8, gidNum);

		// Size
		long size;
		if (entry.getTypeFlag() == 'x' || entry.getTypeFlag() == 'L') {
			size = entry.getSize(); // PAX/LongName payload
		} else if (entry.isDirectory()) {
			size = 0;
		} else {
			size = entry.getSize();
		}
		if (size < 0) {
			throw new IOException("Negative size is not allowed in TAR headers");
		}
		writeNumeric(blockBuffer, 124, 12, size);

		// Mod time
		writeNumeric(blockBuffer, 136, 12, entry.getModTime().getTime() / 1000);

		// Type flag
		blockBuffer[156] = entry.getTypeFlag();

		// magic and version (USTAR)
		System.arraycopy(USTAR_MAGIC, 0, blockBuffer, 257, USTAR_MAGIC.length);
		System.arraycopy(USTAR_VER,   0, blockBuffer, 263, USTAR_VER.length);

		// uname/gname (up to 32 bytes; USTAR field is ASCII; PAX carries the full value if present)
		String unameStr = (entry.getUname() != null && !entry.getUname().isEmpty()) ? entry.getUname() : "user";
		String gnameStr = (entry.getGname() != null && !entry.getGname().isEmpty()) ? entry.getGname() : "group";
		byte[] unameTrunc = truncateUtf8ToBytes(unameStr, 32);
		byte[] gnameTrunc = truncateUtf8ToBytes(gnameStr, 32);
		System.arraycopy(unameTrunc, 0, blockBuffer, 265, unameTrunc.length);
		System.arraycopy(gnameTrunc, 0, blockBuffer, 297, gnameTrunc.length);

		// prefix (345..499)
		if (prefixBytes.length > 0) {
			System.arraycopy(prefixBytes, 0, blockBuffer, 345, prefixBytes.length);
		}

		// Checksum
		Arrays.fill(blockBuffer, 148, 156, (byte) ' ');
		long checksum = 0L;
		for (int i = 0; i < BLOCK_SIZE; i++) checksum += (blockBuffer[i] & 0xFF);
		// checksum is always ascii-octal
		writeOctalAscii(blockBuffer, 148, 8, checksum);

		// Write header (does not count as payload)
		out.write(blockBuffer);

		// Optional defensive wipe of the header buffer (reduces time-in-memory window)
		Arrays.fill(blockBuffer, (byte) 0);

		// Prepare state for this entry's payload
		openEntry = entry;
		entryOpen = true;
		currentSize = 0;
		expectedEntrySize = size;
	}

	private static void writeOctalAscii(byte[] buffer, int offset, int length, long value) {
		// ASCII octal field for checksum with trailing NUL and space for maximum compatibility.
		// Note: other numeric fields are encoded via writeNumeric (octal or GNU base-256).
		// Layout: [leading '0'] + digits + '\0' + ' '  (fits in 'length' bytes)
		String octal = Long.toOctalString(value);
		byte[] digits = asciiBytes(octal);
		int end = offset + length;
		int start = end - 2 - digits.length; // leave room for '\0' and ' '
		Arrays.fill(buffer, offset, start, (byte) '0');
		System.arraycopy(digits, 0, buffer, start, digits.length);
		buffer[end - 2] = 0;            // NUL
		buffer[end - 1] = (byte) ' ';   // space
	}

	/**
	 * Writes a numeric field using classic octal when it fits; otherwise falls back to GNU base-256.
	 * Base-256 is stored as two's complement, big-endian, with the highest bit (0x80) of the first byte
	 * set as a "base-256 marker". For negative values, the arithmetic right shift preserves the sign.
	 */
	private static void writeNumeric(byte[] buffer, int offset, int length, long value) {
		// Try octal first: value must be non-negative and fit (digits + NUL) in the field.
		if (value >= 0) {
			String oct = Long.toOctalString(value);
			byte[] octBytes = asciiBytes(oct);
			if (octBytes.length + 1 <= length) {
				int start = offset + length - octBytes.length - 1;
				Arrays.fill(buffer, offset, start, (byte) '0');
				System.arraycopy(octBytes, 0, buffer, start, octBytes.length);
				buffer[offset + length - 1] = 0;
				return;
			}
		}

		// Fallback: GNU base-256 (two's complement), big-endian with high bit set in the first byte.
		long v = value;
		for (int i = length - 1; i >= 0; i--) {
			buffer[offset + i] = (byte) (v & 0xFF);
			v >>= 8; // arithmetic shift to preserve the sign
		}
		buffer[offset] |= (byte) 0x80;         // base-256 marker
		if (value < 0) buffer[offset] |= 0x40; // explicit negative marker for compatibility
	}

	private static String toUnixSeparators(String p) {
		return p.replace('\\', '/');
	}

	private static String normalizePath(String p) {
		if (p == null || p.length() == 0) return "";
		String s = toUnixSeparators(p);
		while (s.startsWith("./")) s = s.substring(2);
		// Use precompiled pattern to avoid repeated regex compilation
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
		// Use precompiled pattern for collapsing multiple slashes
		s = MULTI_SLASH.matcher(s).replaceAll("/");

		// Resolve '.' and '..'
		String[] parts = s.split("/");
		Deque<String> stack = new ArrayDeque<String>();
		for (int i = 0; i < parts.length; i++) {
			String part = parts[i];
			if (part.length() == 0 || ".".equals(part)) continue;
			if ("..".equals(part)) {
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

	private static String safeBaseName(String path) {
		String s = normalizePath(path);
		if (s.endsWith("/")) s = s.substring(0, s.length() - 1);
		int idx = s.lastIndexOf('/');
		String base = (idx >= 0) ? s.substring(idx + 1) : s;
		if (base.length() == 0) base = "entry";
		base = base.replace('/', '_').replace('\n', '_').replace('\r', '_');
		return base;
	}

	private static String toHexLower(byte[] dig) {
		char[] out = new char[dig.length * 2];
		final char[] HEX = "0123456789abcdef".toCharArray();
		for (int i = 0, j = 0; i < dig.length; i++) {
			int v = dig[i] & 0xFF;
			out[j++] = HEX[v >>> 4];
			out[j++] = HEX[v & 0x0F];
		}
		return new String(out);
	}

	private static String sha256Hex(File file) throws Exception {
		MessageDigest md = MessageDigest.getInstance("SHA-256");
		byte[] buf = new byte[BUFFER_SIZE];
		try (InputStream in = new FileInputStream(file)) {
			int r;
			while ((r = in.read(buf)) != -1) md.update(buf, 0, r);
		} finally {
			Arrays.fill(buf, (byte) 0);
		}
		byte[] dig = md.digest();
		return toHexLower(dig);
	}

	// ---------- PAX helpers ----------

	// Note: very large keys/values will increase the length field accordingly.
	// The record length includes its own digit count, the space, key=value and trailing '\n'.
	private static byte[] paxRecord(String key, String value) {
		byte[] kv = utf8Bytes(key + "=" + value + "\n");
		// len = digits(len) + 1 (space) + kv.length
		int len = kv.length + 1 + 1; // 1 space + 1 digit (estimate)
		while (true) {
			int digits = digitsCount(len);
			int newLen = kv.length + 1 + digits;
			if (newLen == len) break;
			len = newLen;
		}
		byte[] pre = asciiBytes(Integer.toString(len) + " ");
		byte[] out = new byte[pre.length + kv.length];
		System.arraycopy(pre, 0, out, 0, pre.length);
		System.arraycopy(kv, 0, out, pre.length, kv.length);
		return out;
	}

	private static int digitsCount(int n) {
		int d = 1;
		while (n >= 10) { n /= 10; d++; }
		return d;
	}

	// Parse a non-negative decimal string into a long if it fits; otherwise return null.
	private static Long parseDecimalToLongSafe(String s) {
		if (s == null) return null;
		try {
			BigInteger bi = new BigInteger(s.trim());
			if (bi.signum() < 0) return null;
			if (bi.bitLength() > 63) return null; // won't fit into signed long
			return bi.longValue();
		} catch (Exception ignore) {
			return null;
		}
	}

	private static byte[] buildPaxPayload(Map<String, String> attrs) {
		int cap = 0; String value;
		for (Map.Entry<String, String> e : attrs.entrySet()) {
			// crude estimate: key=value + len prefix + space + '\n' + digit growth
			value = e.getValue();
			cap  += e.getKey().length() + (value != null ? value.length() : 0) + 16;
		}
		ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.max(64, cap));
		for (Iterator<Map.Entry<String, String>> it = attrs.entrySet().iterator(); it.hasNext(); ) {
			Map.Entry<String, String> e = it.next();
			String v = e.getValue();
			if (v == null) v = ""; // normalize null to empty to avoid "key=null"
			byte[] rec = paxRecord(e.getKey(), v);
			baos.write(rec, 0, rec.length);
		}
		return baos.toByteArray();
	}

	// Utility to format PAX mtime from milliseconds, preserving millisecond precision.
	// Positive and negative values supported; trims trailing zeros in the fractional part.
	private static String formatPaxMtime(long millis) {
		if (millis == 0L) return "0";

		boolean neg = millis < 0;
		long abs = Math.abs(millis);
		long sec = abs / 1000L;
		long ms  = abs % 1000L;

		if (ms == 0) {
			return neg ? ("-" + sec) : Long.toString(sec);
		}
		String frac = String.format("%03d", ms).replaceFirst("0+$", ""); // trim trailing zeros
		return (neg ? "-" : "") + sec + "." + frac;
	}

	// ---------- USTAR path helpers ----------

	private static class UstarFields {
		byte[] name;   // <= 100 bytes (or truncated)
		byte[] prefix; // <= 155 bytes (or empty)
		boolean fits;  // true if it fit 100/155, false if truncated
		UstarFields(byte[] n, byte[] p, boolean f) { this.name = n; this.prefix = p; this.fits = f; }
	}

	// USTAR name/prefix fields are ASCII-only; we encode/truncate as UTF-8 for partial compatibility.
	// The full UTF-8 path is always provided via PAX 'path' and should be preferred by readers.
	private static UstarFields splitUstarFields(String fullPath, boolean isDir) {
		String path = sanitizeToRelative(fullPath);
		if (isDir && !path.endsWith("/")) path += "/";

		byte[] full = utf8Bytes(path);
		if (full.length <= NAME_FIELD_LEN) {
			return new UstarFields(full, new byte[0], true);
		}

		// Remove trailing '/' when computing name/prefix (we'll put it back in name later)
		boolean hadSlash = path.endsWith("/");
		String work = hadSlash ? path.substring(0, path.length() - 1) : path;

		// Try to split into prefix + base (up to 255 bytes total: base<=100, prefix<=155)
		int pos = work.length();
		while ((pos = work.lastIndexOf('/', pos - 1)) >= 0) {
			String prefixStr = work.substring(0, pos);
			String baseStr = work.substring(pos + 1);
			if (hadSlash) baseStr = baseStr + "/"; // directories end with '/'

			byte[] baseBytes = utf8Bytes(baseStr);
			byte[] prefixBytes = utf8Bytes(prefixStr);

			if (baseBytes.length <= NAME_FIELD_LEN && prefixBytes.length <= PREFIX_FIELD_LEN) {
				return new UstarFields(baseBytes, prefixBytes, true);
			}
		}

		// Didn't fit in USTAR: return truncated basename (partial compatibility)
		String base = work.substring(work.lastIndexOf('/') + 1);
		if (hadSlash) base = base + "/";
		byte[] baseBytes = truncateUtf8ToBytes(base, NAME_FIELD_LEN);
		return new UstarFields(baseBytes, new byte[0], false);
	}

	private static List<String> parentDirsOf(String fullPath) {
		String p = sanitizeToRelative(fullPath);
		boolean isDir = p.endsWith("/");
		if (isDir && p.length() > 0) {
			p = p.substring(0, p.length() - 1); // remove trailing '/'
		}
		String[] parts = p.split("/");
		List<String> out = new ArrayList<String>();
		if (parts.length <= 1) return out; // no parents

		StringBuilder sb = new StringBuilder();
		// Iterate up to (length - 1) to exclude the last component (file name or the directory itself)
		for (int i = 0; i < parts.length - 1; i++) {
			if (parts[i].isEmpty()) continue;
			if (sb.length() > 0) sb.append('/');
			sb.append(parts[i]);
			out.add(sb.toString() + "/");
		}
		return out;
	}

	private static byte[] truncateUtf8ToBytes(String s, int maxBytes) {
		byte[] b = utf8Bytes(s);
		return truncateUtf8ToBytes(b, maxBytes);
	}

	// Safe UTF-8 truncation: never end with a dangling lead byte.
	// Keeps only full code points within maxBytes.
	private static byte[] truncateUtf8ToBytes(byte[] b, int maxBytes) {
		if (b.length <= maxBytes) return b;
		if (maxBytes <= 0) return new byte[0];

		int cut = maxBytes;

		while (cut > 0) {
			// Find the start of the last UTF-8 sequence that ends at or before 'cut'
			int start = cut - 1;
			// Walk back over continuation bytes (10xxxxxx)
			while (start >= 0 && (b[start] & 0xC0) == 0x80) start--;

			if (start < 0) return new byte[0]; // nothing valid fits

			// Determine expected length from lead byte
			int lead = b[start] & 0xFF;
			int need;
			if ((lead & 0x80) == 0x00)      need = 1; // 0xxxxxxx
			else if ((lead & 0xE0) == 0xC0) need = 2; // 110xxxxx
			else if ((lead & 0xF0) == 0xE0) need = 3; // 1110xxxx
			else if ((lead & 0xF8) == 0xF0) need = 4; // 11110xxx
			else {
				// Invalid lead (e.g., 111110xx or 1111110x): drop this byte and try earlier
				cut = start;
				continue;
			}

			// If the full code point (lead + continuation) fits, keep up to 'cut'
			if (start + need <= cut) {
				return Arrays.copyOf(b, cut);
			}

			// Otherwise, move 'cut' to the lead and try previous code point
			cut = start;
		}
		return new byte[0];
	}

	private static byte[] asciiBytes(String s) {
		return s.getBytes(StandardCharsets.US_ASCII);
	}
	private static byte[] utf8Bytes(String s) {
		return s.getBytes(StandardCharsets.UTF_8);
	}
}