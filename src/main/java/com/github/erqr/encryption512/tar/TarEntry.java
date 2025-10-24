package com.github.erqr.encryption512.tar;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Date;
import java.util.Set;

/**
 * Represents a TAR entry.
 * Supports:
 * - typeFlag: '0' file, '5' directory, 'x' PAX, 'L' GNU LongName.
 * - expectedSha256: expected (hex) SHA-256 value (via PAX)
 * - sourceFile: source file (for the writer to compute SHA-256)
 * - mode/uid/gid/uname/gname: permission and ownership metadata (when possible)
 *   Notes:
 *   - uid/gid are preserved as raw decimal strings (from PAX) for maximum compatibility (USTAR numeric is best-effort)
 *     Unknown values are null.
 */
public class TarEntry {
	private String name;
	private long size;
	private long modTime;
	private boolean directory;
	private byte typeFlag; // '0', '5', 'x', 'L', ...
	private String expectedSha256; // optional, from PAX
	private File sourceFile; // optional, used on write to compute SHA-256
	private int mode; // POSIX permission bits (0..07777)

	// Raw PAX uid/gid as strings (maximum compatibility; unknown=null/empty)
	private String uidStr; // decimal string from PAX "uid"
	private String gidStr; // decimal string from PAX "gid"

	private String uname; // may be null/empty
	private String gname; // may be null/empty

	private static final int DEFAULT_FILE_MODE = 0644;
	private static final int DEFAULT_DIR_MODE  = 0755;

	public TarEntry(File file) {
		this.sourceFile = file;
		this.name = file.getName(); // The actual full path will be resolved by TarOutputStream
		this.size = file.isDirectory() ? 0 : file.length();
		this.modTime = file.lastModified();
		this.directory = file.isDirectory();
		this.typeFlag = directory ? (byte) '5' : (byte) '0';
		this.mode = detectModeFromFile(file);
		detectOwnerGroupFromFile(file);
	}

	public TarEntry(String name) {
		this.name = name;
		this.size = 0;
		this.modTime = System.currentTimeMillis();
		this.directory = false;
		this.typeFlag = (byte) '0';
		this.mode = DEFAULT_FILE_MODE;
		this.uname = defaultUserName();
		this.gname = "group";
	}

	public TarEntry(File file, String name) {
		this.sourceFile = file;
		this.name = name;
		this.size = (file != null && file.isFile()) ? file.length() : 0;
		this.modTime = (file != null) ? file.lastModified() : System.currentTimeMillis();
		this.directory = (file != null && file.isDirectory());
		this.typeFlag = this.directory ? (byte) '5' : (byte) '0';
		this.mode = (file != null) ? detectModeFromFile(file) : (this.directory ? DEFAULT_DIR_MODE : DEFAULT_FILE_MODE);
		if (file != null) {
			detectOwnerGroupFromFile(file);
		} else {
			this.uname = defaultUserName();
			this.gname = "group";
		}
	}

	public String getName() { return name; }
	public void setName(String name) { this.name = name; }

	public long getSize() { return size; }
	public void setSize(long size) { this.size = size; }

	public Date getModTime() { return new Date(modTime); }
	public void setModTime(long modTimeMillis) { this.modTime = modTimeMillis; }
	public long getModTimeMillis() { return modTime; }

	public boolean isDirectory() { return directory; }

	/**
	 * Sets directory flag without overwriting typeFlag if it's a special entry ('x', 'L', ...).
	 */
	public void setDirectory(boolean directory) {
		this.directory = directory;
		if (this.typeFlag == 0 || this.typeFlag == '0' || this.typeFlag == '5') {
			this.typeFlag = directory ? (byte) '5' : (byte) '0';
		}
		if (directory) {
			this.size = 0;
		}
	}

	public byte getTypeFlag() { return typeFlag; }
	public void setTypeFlag(byte typeFlag) { this.typeFlag = typeFlag; }

	public String getExpectedSha256() { return expectedSha256; }
	public void setExpectedSha256(String expectedSha256) { this.expectedSha256 = expectedSha256; }

	public File getSourceFile() { return sourceFile; }
	public void setSourceFile(File sourceFile) { this.sourceFile = sourceFile; }

	public int getMode() { return mode & 07777; }
	public void setMode(int mode) { this.mode = (mode & 07777); }

	public String getUidString() { return uidStr; }
	public void setUidString(String uidStr) { this.uidStr = emptyToNull(uidStr); }

	public String getGidString() { return gidStr; }
	public void setGidString(String gidStr) { this.gidStr = emptyToNull(gidStr); }

	public String getUname() { return uname; }
	public void setUname(String uname) { this.uname = uname; }

	public String getGname() { return gname; }
	public void setGname(String gname) { this.gname = gname; }

	private static int detectModeFromFile(File f) {
		if (f == null) return DEFAULT_FILE_MODE;
		int base = f.isDirectory() ? DEFAULT_DIR_MODE : DEFAULT_FILE_MODE;
		try {
			Path p = f.toPath();
			Set<PosixFilePermission> perms = Files.getPosixFilePermissions(p);
			int m = 0;
			if (perms.contains(PosixFilePermission.OWNER_READ))    m |= 0400;
			if (perms.contains(PosixFilePermission.OWNER_WRITE))   m |= 0200;
			if (perms.contains(PosixFilePermission.OWNER_EXECUTE)) m |= 0100;

			if (perms.contains(PosixFilePermission.GROUP_READ))    m |= 0040;
			if (perms.contains(PosixFilePermission.GROUP_WRITE))   m |= 0020;
			if (perms.contains(PosixFilePermission.GROUP_EXECUTE)) m |= 0010;

			if (perms.contains(PosixFilePermission.OTHERS_READ))    m |= 0004;
			if (perms.contains(PosixFilePermission.OTHERS_WRITE))   m |= 0002;
			if (perms.contains(PosixFilePermission.OTHERS_EXECUTE)) m |= 0001;

			return m;
		} catch (Throwable ignore) {
			int m = base;
			try {
				if (Files.isExecutable(f.toPath())) {
					m |= 0111;
				}
			} catch (Throwable t) {
				if (f.canExecute()) m |= 0111;
			}
			return m;
		}
	}

	private void detectOwnerGroupFromFile(File f) {
		this.uname = defaultUserName();
		this.gname = "group";
		this.uidStr = null; // unknown
		this.gidStr = null; // unknown
		if (f == null) return;
		try {
			Path p = f.toPath();
			try {
				// owner
				String owner = Files.getOwner(p).getName();
				if (owner != null && !owner.isEmpty()) this.uname = owner;
			} catch (Throwable ignore) {}
			try {
				// group (POSIX)
				PosixFileAttributes attrs = Files.readAttributes(p, PosixFileAttributes.class);
				if (attrs != null && attrs.group() != null) {
					String g = attrs.group().getName();
					if (g != null && !g.isEmpty()) this.gname = g;
				}
			} catch (Throwable ignore) {}
			// Numeric uid/gid: no standard Java API; uid/gid are preserved via PAX strings (uidStr/gidStr). Unknown remains null.
		} catch (Throwable ignoreOuter) {}
	}

	private static String defaultUserName() {
		String u = System.getProperty("user.name");
		return (u != null && !u.isEmpty()) ? u : "user";
	}

	private static String emptyToNull(String s) {
		return (s == null || s.trim().isEmpty()) ? null : s.trim();
	}
}