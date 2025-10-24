package com.github.erqr.encryption512;

import com.github.erqr.encryption512.tar.TarEntry;
import com.github.erqr.encryption512.tar.TarInputStream;
import com.github.erqr.encryption512.tar.TarOutputStream;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.Console;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PushbackInputStream;

import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.attribute.UserPrincipal;

import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import java.util.zip.CRC32;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * FileCryptor - Secure file container with Argon2id KDF and a chunked stream cipher + Poly1305.
 *
 * Features:
 * - Public container header with CRC (versioned).
 * - Encrypt / List / Decrypt / Info / Verify operations.
 * - Optional TAR pass-through: if the input is .tar/.tar.gz/.tgz, encrypt it as-is (no re-tarring).
 * - Optional compression (GZIP) for the TAR pipeline.
 * - Adjustable stream chunk size (stored in the header). CLI: --chunk <size> (default: 1M).
 * - Tunable Argon2id parameters (memory/iterations/parallelism) for encrypt and benchmark.
 * - Overwrite safety policy (ASK/ALWAYS/NEVER) via -y.
 * - Optional splitting into .partN files (the first part carries the header).
 * - Public payload inspection (info) without password (structure and overhead statistics).
 * - Verify command: checks per-file SHA-256 recorded in PAX headers against decrypted content.
 * - Auto-verify right after encrypt.
 * - Benchmark mode (TAR+Encrypt pipeline or synthetic), no on-disk output.
 */
public class FileCryptor {

	private static final String VERSION = "1.0";
	private static final byte[] MAGIC = asciiBytes("ENCF");
	private static final int BUFFER_SIZE = 1 << 16; // 64 KiB

	// Argon2 default parameters
	private static final int DEFAULT_MEMORY      = 500 * 1024; // 500MiB in KiB
	private static final int DEFAULT_ITERATIONS  = 10;
	private static final int DEFAULT_PARALLELISM = 4;

	private static final int SALT_LENGTH  = 128;
	private static final int NONCE_LENGTH =  16;

	private static final int MAC_KEY_LENGTH =  32;   // key for HmacSHA256 (256 bits)

	private static final char[] HEX_UPPER = "0123456789ABCDEF".toCharArray();
	private static final char[] HEX_LOWER = "0123456789abcdef".toCharArray();

	// Chunk size default (bytes)
	private static final int DEFAULT_CHUNK_SIZE = ChunkedPoly1305Cipher.DEFAULT_CHUNK_SIZE; // unify with cipher

	// Overwrite policy for file outputs
	public enum OverwritePolicy { ASK, ALWAYS, NEVER }

	// Pair of derived keys
	private static class Keys {
		final byte[] encKey; // for encryption
		final byte[] macKey; // for HmacSHA256 (will be tied to the header)
		Keys(byte[] encKey, byte[] macKey) {
			this.encKey = encKey;
			this.macKey = macKey;
		}
		void destroy() {
			wipe(encKey);
			wipe(macKey);
		}
	}

	private static void wipe(byte[] a) {
		if (a != null) Arrays.fill(a, (byte) 0);
	}
	private static void wipe(char[] a) {
		if (a != null) Arrays.fill(a, '\0');
	}

	private static boolean ctEqual(char[] a, char[] b) {
		if (a == null || b == null) return false;
		int diff = a.length ^ b.length;
		int len = Math.min(a.length, b.length);
		for (int i = 0; i < len; i++) {
			diff |= (a[i] ^ b[i]);
		}
		return diff == 0;
	}

	private static boolean ctEqual(byte[] a, byte[] b) {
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

	/**
	 * Reads password interactively. Uses Console.readPassword() when available (no echo).
	 * In environments without Console (e.g., IDE), falls back to reading with echo (less secure).
	 * For encrypt, confirms the password.
	 */
	private static char[] promptPassword(boolean confirm) throws IOException {
		Console cons = System.console();
		if (cons != null) {
			while (true) {
				char[] p1 = cons.readPassword("Password: ");
				if (p1 == null || p1.length == 0) {
					wipe(p1);
					System.err.println("Empty password. Try again.");
					continue;
				}
				if (!confirm) return p1;

				char[] p2 = cons.readPassword("Confirm password: ");
				boolean ok = ctEqual(p1, p2);
				wipe(p2);
				if (ok) return p1;
				wipe(p1);
				System.err.println("Passwords do not match. Try again.");
			}
		}

		// Less secure fallback (visible echo)
		System.err.println("Warning: Console unavailable; the typed password will be visible.");
		final PushbackInputStream is = new PushbackInputStream(System.in, 1);
		while (true) {
			System.err.print("Password: ");
			char[] p1 = readLineToCharArray(is);
			if (p1 == null || p1.length == 0) {
				wipe(p1);
				System.err.println("Empty password. Try again.");
				continue;
			}
			if (!confirm) return p1;
			System.err.print("Confirm password: ");
			char[] p2 = readLineToCharArray(is);
			boolean ok = ctEqual(p1, p2);
			wipe(p2);
			if (ok) return p1;
			wipe(p1);
			System.err.println("Passwords do not match. Try again.");
		}
	}

	private static char[] readLineToCharArray(InputStream is) throws IOException {
		ByteArrayOutputStream baos = new ByteArrayOutputStream(64);
		while (true) {
			int b = is.read();
			if (b == -1 || b == '\n') break;
			if (b == '\r') {
				int c = is.read();
				// Accept CRLF as single line ending; push back if not '\n'
				if (c != '\n' && c != -1 && is instanceof PushbackInputStream) {
					((PushbackInputStream) is).unread(c);
				}
				break;
			}
			baos.write(b);
		}
		byte[] raw = baos.toByteArray();
		char[] out = new char[raw.length];
		for (int i = 0; i < raw.length; i++) out[i] = (char) (raw[i] & 0xFF);
		// Zero raw
		Arrays.fill(raw, (byte) 0);
		return out;
	}

	public static void main(String[] args) {
		if (args.length == 0) {
			printHelp();
			return;
		}

		String command = args[0].toLowerCase(Locale.ROOT);

		try {
			switch (command) {
				case "encrypt":
					handleEncrypt(args);
					break;
				case "decrypt":
					handleDecrypt(args);
					break;
				case "list":
					handleList(args);
					break;
				case "info":
					handleInfo(args);
					break;
				case "benchmark":
					handleBenchmark(args);
					break;
				case "verify":
					handleVerify(args);
					break;
				case "help":
					printHelp();
					break;
				default:
					System.err.println("Unknown command: " + command);
					printHelp();
			}
		} catch (Exception e) {
			System.err.println("Error: " + e.getMessage());
			e.printStackTrace();
		}
	}

	private static void handleEncrypt(String[] args) throws Exception {
		Map<String, Object> params = parseEncryptArgs(args);

		String outputFile = (String) params.get("output");
		@SuppressWarnings("unchecked")
			List<String> inputFiles = (List<String>) params.get("files");
		Integer memory = (Integer) params.get("memory");
		Integer iterations = (Integer) params.get("iterations");
		Integer parallelism = (Integer) params.get("parallelism");
		int chunkSize = params.get("chunk") != null ? (Integer) params.get("chunk") : DEFAULT_CHUNK_SIZE;
		int cipherId = (Integer) params.get("cipherId");
		int compressLevel = (Integer) params.get("compressLevel");
		Long splitSize = (Long) params.get("splitSize");
		OverwritePolicy policy = (OverwritePolicy) params.get("overwritePolicy");

		if (outputFile == null || inputFiles.isEmpty()) {
			System.err.println("Required parameters: -o <output> -f <files>");
			return;
		}

		// Harden minimal Argon2 bounds
		final int MIN_MEMORY_KB = 8 * 1024; // 8 MiB
		final int MIN_ITER      = 1;
		final int MIN_LANES     = 1;

		if (memory < MIN_MEMORY_KB) {
			System.err.println("Warning: Argon2 memory too low (" + memory + " KB); clamping to " + MIN_MEMORY_KB + " KB");
			memory = MIN_MEMORY_KB;
		}
		if (iterations < MIN_ITER) {
			System.err.println("Warning: Argon2 iterations too low (" + iterations + "); clamping to " + MIN_ITER);
			iterations = MIN_ITER;
		}
		if (parallelism < MIN_LANES) {
			System.err.println("Warning: Argon2 parallelism too low (" + parallelism + "); clamping to " + MIN_LANES);
			parallelism = MIN_LANES;
		}

		// Normalize output path and extension
		if (!outputFile.endsWith(".encf")) outputFile += ".encf";
		Path desired = Paths.get(outputFile).toAbsolutePath();

		// Resolve destination according to overwrite policy
		Path target = FileOverwrite.resolveDestination(desired, policy);
		System.out.println("Output file: " + target.toString() + " (policy=" + policy + ")");

		// Determine whether to pass-through a pre-existing TAR/TAR.GZ without creating a new TAR
		boolean passThroughTar = false;
		boolean passThroughIsGz = false;
		File passThroughFile = null;
		if (inputFiles.size() == 1) {
			File single = new File(inputFiles.get(0));
			if (single.isFile()) {
				String n = single.getName().toLowerCase(Locale.ROOT);
				if (n.endsWith(".tar") || n.endsWith(".tar.gz") || n.endsWith(".tgz")) {
					passThroughTar = true;
					passThroughIsGz = n.endsWith(".tar.gz") || n.endsWith(".tgz");
					passThroughFile = single;
				}
			}
		}

		// Effective compression status for the payload (gzip when passing through .tar.gz/.tgz only)
		boolean effectiveCompressed = passThroughTar ? passThroughIsGz : (compressLevel > 0);

		System.out.println("Starting encryption...");

		System.out.println();
		System.out.println("KDF: Argon2id");
		System.out.println("Argon2 memory: " + formatArgon2Mem(memory) + " (" + memory + " KiB)");
		System.out.println("Argon2 iterations: " + iterations);
		System.out.println("Argon2 parallelism: " + parallelism);

		// Show GZIP level chosen, or pass-through status
		if (passThroughTar) {
			System.out.println("Compression: " + (passThroughIsGz ? "Yes (GZIP, pass-through)" : "No (pass-through TAR)"));
		} else {
			System.out.println("Compression: " + (compressLevel > 0 ? ("Yes (GZIP, level " + compressLevel + ")") : "No"));
		}
		System.out.println("Chunk size: " + human(chunkSize));
		System.out.println("Cipher: " + (cipherId == 1 ? "XChaCha20" : "QZE512"));
		System.out.println();

		// Salt and Nonce
		SecureRandom random = new SecureRandom();
		byte[] salt = new byte[SALT_LENGTH];
		byte[] nonce = new byte[NONCE_LENGTH];
		random.nextBytes(salt);
		random.nextBytes(nonce);

		// Header
		FileHeader header  = new FileHeader();
		header.version     = VERSION;
		header.salt        = salt;
		header.nonce       = nonce;
		header.memory      = memory;
		header.iterations  = iterations;
		header.parallelism = parallelism;
		header.chunkSize   = chunkSize;
		header.cipherId    = cipherId;
		header.compressed  = effectiveCompressed;

		ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
		writeHeader(headerBytes, header);
		byte[] headerData = headerBytes.toByteArray();

		if (splitSize != null && splitSize > 0 && splitSize <= headerData.length) {
			throw new IllegalArgumentException("Part size (-s) must be larger than the header size (" + headerData.length + " bytes).");
		}

		// Pre-hash stage (SHA-256) for all inputs when not in pass-through mode, using canonical keys (collect and lookup).
		Map<File, String> preHashes = null;
		if (!passThroughTar) {
			System.out.println("Pre-hashing input files (SHA-256)...");
			HashStats hs = prehashInputs(inputFiles);
			preHashes = hs.hashes;
			double seconds = hs.elapsedNanos / 1_000_000_000.0;
			double mbps = (hs.totalBytes / (1024.0 * 1024.0)) / Math.max(1e-9, seconds);
			System.out.printf(Locale.ROOT,
				"Hashing completed: files=%d, total=%s (%d bytes), time=%s, throughput=%.2f MiB/s%n",
				hs.filesCount, human(hs.totalBytes), hs.totalBytes, TransferStats.formatTime(hs.elapsedNanos), mbps);
			System.out.println();
		}

		char[] password = null;
		Keys baseKeys = null;
		byte[] macKeyPrime = null;

		OutputStream targetOut = null;
		OutputStream encOut = null;

		// Write to temporary artifacts first; only rename to final if successful (and verify OK).
		final boolean useSplit = (splitSize != null && splitSize > 0);
		final Path tmpBase = Paths.get(target.toString() + ".tmp");

		boolean encryptOk = false; // set true only if encryption pipeline completed successfully
		boolean verifyOk = false;

		try {
			password = promptPassword(true); // with confirmation

			System.out.println("Deriving keys with Argon2id...");
			int encKeyLen = encKeyLen(header.cipherId);
			baseKeys = deriveKeys(password, salt, memory, iterations, parallelism, encKeyLen);
			wipe(password); password = null;

			// macKey' = HMAC-SHA256(macKey, "ctx" || header)
			macKeyPrime = hmacSha256(baseKeys.macKey, asciiBytes("ctx"), headerData);

			// Open target stream (temporary)
			if (useSplit) {
				// On-the-fly splitting (no double I/O); ALWAYS overwrite temporary artifacts
				targetOut = new SplitOutputStream(tmpBase, splitSize);
			} else {
				// Single temporary file (ALWAYS overwrite)
				targetOut = FileOverwrite.newOutputStream(tmpBase, OverwritePolicy.ALWAYS);
			}

			// Write header
			targetOut.write(headerData);

			// Encrypt payload
			byte[] encKeyForEnc = Arrays.copyOf(baseKeys.encKey, baseKeys.encKey.length);
			byte[] macKeyPrimeForEnc = Arrays.copyOf(macKeyPrime, macKeyPrime.length);

			encOut = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(
				targetOut, encKeyForEnc, macKeyPrimeForEnc, nonce, chunkSize, true, header.cipherId);

			if (passThroughTar) {

				// Pass-through: just encrypt the provided .tar/.tar.gz file as-is (no extra TAR or GZIP layer)
				byte[] buf = new byte[BUFFER_SIZE];
				try (InputStream in = new FileInputStream(passThroughFile)) {
					int r;
					while ((r = in.read(buf)) != -1) {
						encOut.write(buf, 0, r);
					}
				} finally {
					Arrays.fill(buf, (byte)0);
				}

				encOut.close(); // close encryption pipeline
			} else {
				// Standard path: create a TAR (optionally GZIP) then encrypt
				createTarArchive(inputFiles, encOut, compressLevel, preHashes);
				// TarOutputStream.close() closes the entire pipeline
			}

			// Ensure top-level stream is closed before rename/verify
			try { if (encOut != null) encOut.close(); } catch (IOException ignore) {}
			try { if (targetOut != null) targetOut.close(); } catch (IOException ignore) {}
			if (encKeyForEnc != null) Arrays.fill(encKeyForEnc, (byte)0);
			if (macKeyPrimeForEnc != null) Arrays.fill(macKeyPrimeForEnc, (byte)0);

			encryptOk = true;
			System.out.println("\nEncryption completed (temporary artifacts created).");
		} catch (Exception e) {
			// On any error: cleanup temporaries and do not proceed with verification
			try { if (encOut != null) encOut.close(); } catch (IOException ignore) {}
			try { if (targetOut != null) targetOut.close(); } catch (IOException ignore) {}
			cleanupTemporaryArtifacts(tmpBase, useSplit);
			throw e;
		} finally {
			wipe(password);
			// headerData/salt/nonce are public; they don't need wiping
		}

		// Only attempt verification if encryption completed successfully
		if (!encryptOk) {
			cleanupTemporaryArtifacts(tmpBase, useSplit);
			throw new IOException("Encryption failed; temporary output removed.");
		}

		boolean noVerify = Boolean.TRUE.equals(params.get("noVerify"));
		if (!noVerify) {
			String verifyInputPath = useSplit ? (tmpBase.toString() + ".part1") : tmpBase.toString();
			try {
				if (passThroughTar) {
					System.out.println("\nRunning post-encrypt verification (blocks)...");
					List<File> parts = resolveParts(verifyInputPath);
					int headerSize = headerData.length;
					InputStream payloadIn = new MultiPartPayloadInputStream(parts, headerSize);

					InputStream decIn = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
						payloadIn, baseKeys.encKey, macKeyPrime, header.nonce, header.chunkSize, true, header.cipherId);

					byte[] buf = new byte[BUFFER_SIZE];
					try {
						while (true) {
							int r = decIn.read(buf);
							if (r == -1) break;
						}
						verifyOk = true;
						System.out.println("Auto-verify (blocks): OK");
					} catch (ChunkedPoly1305Cipher.ChunkedDecryptingInputStream.AuthenticationException ae) {
						verifyOk = false;
						System.out.println("Auto-verify (blocks): FAIL");
					} catch (IOException ioe) {
						verifyOk = false;
						System.out.println("Auto-verify (blocks): FAIL (" + ioe.getMessage() + ")");
					} finally {
						Arrays.fill(buf, (byte)0);
						try { decIn.close(); } catch (IOException ignore) {}
					}
				} else {
					System.out.println("\nRunning post-encrypt verification on temporary artifacts...");
					List<File> parts = resolveParts(verifyInputPath);
					int headerSize = headerData.length;
					InputStream payloadIn = new MultiPartPayloadInputStream(parts, headerSize);
					InputStream decIn = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
						payloadIn, baseKeys.encKey, macKeyPrime, header.nonce, header.chunkSize, true, header.cipherId);
					InputStream plainIn = header.compressed ? new GZIPInputStream(decIn) : decIn;
					try {
						verifyOk = verifyTarStream(plainIn);
						System.out.println(verifyOk ? "Auto-verify: OK" : "Auto-verify: FAIL");
					} finally {
						try { plainIn.close(); } catch (IOException ignore) {}
					}
				}

				if (!verifyOk) {
					cleanupTemporaryArtifacts(tmpBase, useSplit);
					throw new IOException("Verification failed; temporary output removed. No file was produced.");
				}
			} catch (IOException ioe) {
				cleanupTemporaryArtifacts(tmpBase, useSplit);
				throw ioe;
			}
		} else {
			System.out.println("\nSkipping post-encrypt verification (--no-verify).");
		}

		// Rename temporary artifact(s) to the final destination
		if (useSplit) {
			renameSplitParts(tmpBase, target);
			System.out.println("\nEncryption completed: " + target.toString() + ".part1 (multi-part)");
		} else {
			try {
				Files.move(tmpBase, target, StandardCopyOption.REPLACE_EXISTING);
				System.out.println("\nEncryption completed: " + target.toString());
			} catch (IOException ioe) {
				System.err.println("Warning: could not rename temporary file to final destination. Temporary file kept at: " + tmpBase);
				throw ioe;
			}
		}

		// Destroy sensitive material after verification and finalization
		wipe(macKeyPrime);
		if (baseKeys != null) baseKeys.destroy();
	}

	private static void handleDecrypt(String[] args) throws Exception {
		Map<String, Object> params = parseDecryptArgs(args);

		String outputPath = (String) params.get("output");
		String inputFile = (String) params.get("file");
		boolean asTar = (Boolean) params.get("asTar");
		OverwritePolicy policy = (OverwritePolicy) params.get("overwritePolicy");

		if (outputPath == null || inputFile == null) {
			System.err.println("Required parameters: -o <destination> -f <file>");
			return;
		}

		System.out.println("Starting decryption...");

		// Read header from the first part (supports .encf.partN inputs)
		FileHeader header = readHeader(resolveFirstPartPath(inputFile));

		char[] password = null;
		Keys baseKeys = null;
		byte[] macKeyPrime = null;

		try {
			password = promptPassword(false);

			System.out.println();
			System.out.println("KDF: Argon2id");
			System.out.println("Argon2 memory: " + formatArgon2Mem(header.memory) + " (" + header.memory + " KiB)");
			System.out.println("Argon2 iterations: " + header.iterations);
			System.out.println("Argon2 parallelism: " + header.parallelism);
			System.out.println("Compression: " + (header.compressed ? "Yes (GZIP)" : "No"));
			System.out.println("Chunk size: " + human(header.chunkSize));
			System.out.println("Cipher: " + (header.cipherId == 1 ? "XChaCha20" : "QZE512"));
			System.out.println();

			System.out.println("Deriving keys with Argon2id...");

			int encKeyLen = encKeyLen(header.cipherId);
			baseKeys = deriveKeys(password, header.salt, header.memory, header.iterations, header.parallelism, encKeyLen);
			wipe(password); password = null;

			ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
			writeHeader(headerBytes, header);
			byte[] headerData = headerBytes.toByteArray();

			macKeyPrime = hmacSha256(baseKeys.macKey, asciiBytes("ctx"), headerData);

			List<File> parts = resolveParts(inputFile);
			int headerSize = headerData.length;

			InputStream payloadIn = new MultiPartPayloadInputStream(parts, headerSize);
			InputStream decIn = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
				payloadIn, baseKeys.encKey, macKeyPrime, header.nonce, header.chunkSize, true, header.cipherId);

			if (asTar) {
				// Resolve final output as a file path:
				// - If -o points to a directory (existing or trailing separator), create "<dirName>.tar[.gz]" inside it;
				// - If -o is a file path, use it as-is; if it has no recognizable extension, append ".tar" or ".tar.gz".
				Path dest = resolveTarOutputPath(outputPath, header.compressed);

				// Write the decrypted payload as-is. If compressed=true, this is a .tar.gz stream.
				copyStreamToFile(decIn, dest, policy);
				System.out.println("File extracted as: " + dest.toString());
			} else {
				// Normal extract: feed a plain TAR stream to the TAR extractor.
				InputStream plainIn = header.compressed ? new GZIPInputStream(decIn) : decIn;
				@SuppressWarnings("unchecked")
				List<String> selected = (List<String>) params.get("selectedFiles");
				extractTarArchiveFromStream(plainIn, new File(outputPath), selected, policy);
				System.out.println("Decryption completed at: " + outputPath);
			}
		} finally {
			wipe(macKeyPrime);
			if (baseKeys != null) baseKeys.destroy();
			wipe(password);
		}
	}

	private static void handleList(String[] args) throws Exception {
		if (args.length < 2) {
			System.err.println("Usage: list <file.encf|.encf.partN>");
			return;
		}
		String inputFile = args[1];
		FileHeader header = readHeader(resolveFirstPartPath(inputFile));

		char[] password = null;
		Keys baseKeys = null;
		byte[] macKeyPrime = null;

		try {
			password = promptPassword(false);

			int encKeyLen = encKeyLen(header.cipherId);
			baseKeys = deriveKeys(password, header.salt, header.memory, header.iterations, header.parallelism, encKeyLen);
			wipe(password); password = null;

			ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
			writeHeader(headerBytes, header);
			byte[] headerData = headerBytes.toByteArray();
			macKeyPrime = hmacSha256(baseKeys.macKey, asciiBytes("ctx"), headerData);

			List<File> parts = resolveParts(inputFile);
			int headerSize = headerData.length;

			InputStream payloadIn = new MultiPartPayloadInputStream(parts, headerSize);
			InputStream decIn = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
				payloadIn, baseKeys.encKey, macKeyPrime, header.nonce, header.chunkSize, true, header.cipherId);
			InputStream plainIn = header.compressed ? new GZIPInputStream(decIn) : decIn;
			TarInputStream tar = new TarInputStream(plainIn);
			try {
				TarEntry entry;
				System.out.println("\nFiles in container:");
				System.out.println("===================");
				while ((entry = tar.getNextEntry()) != null) {
					System.out.println(entry.getName());
				}
			} finally {
				try { tar.close(); } catch (IOException ignore) {}
			}
		} finally {
			wipe(macKeyPrime);
			if (baseKeys != null) baseKeys.destroy();
			wipe(password);
		}
	}

	private static void handleInfo(String[] args) throws Exception {
		if (args.length < 2) {
			System.err.println("Usage: info <file.encf|.encf.partN> [-k]");
			return;
		}

		String inputFile = args[1];
		boolean kFlag = false;

		for (int i = 2; i < args.length; i++) {
			if ("-k".equals(args[i])) {
				kFlag = true;
			}
		}

		// Read public header
		FileHeader header = readHeader(resolveFirstPartPath(inputFile));

		// Show public header parameters
		System.out.println("\nFile information:");
		System.out.println("=================");
		String versionToShow = (header.version != null ? header.version : VERSION);
		System.out.println("Container version: " + versionToShow);
		System.out.println("KDF: Argon2id");
		System.out.println("Argon2 memory: " + formatArgon2Mem(header.memory) + " (" + header.memory + " KiB)");
		System.out.println("Argon2 iterations: " + header.iterations);
		System.out.println("Argon2 parallelism: " + header.parallelism);
		System.out.println("Compression: " + (header.compressed ? "Yes (GZIP)" : "No"));
		System.out.println("Chunk size: " + human(header.chunkSize));
		System.out.println("Cipher: " + (header.cipherId == 1 ? "XChaCha20" : "QZE512"));
		System.out.println("Header CRC (CRC32): " + String.format("%08X", header.headerCRC));

		System.out.println("\nPublic parameters (hex):");
		System.out.println("Salt (" + header.salt.length + " bytes):  " + bytesToHex(header.salt));
		System.out.println("Nonce (" + header.nonce.length + " bytes): " + bytesToHex(header.nonce));

		// Collect public information about the payload (no password)
		PublicPayloadInfo pi = collectPublicInfo(inputFile, header);

		// Preamble and base nonce of the chunked stream
		System.out.println("\nCipher preamble (public):");
		System.out.println("-------------------------");
		System.out.println("CSCH magic: " + (pi.preambleOk ? "OK" : "Invalid/missing"));
		if (pi.nonceBase16 != null) {
			System.out.println("Base nonce (16 bytes): " + bytesToHex(pi.nonceBase16));
			boolean nonceMatch = ctEqual(pi.nonceBase16, header.nonce);
			System.out.println("Base nonce matches header nonce: " + (nonceMatch ? "OK" : "FAIL"));
		} else {
			System.out.println("Base nonce (16 bytes): n/a");
		}

		// Chunk statistics
		System.out.println("\nPublic chunk statistics:");
		System.out.println("------------------------");
		System.out.println("Total chunks: " + pi.chunkCount);
		System.out.println("Total plaintext size (sum of ptLen in headers): " +
						   human(pi.totalPlaintext) + " (" + pi.totalPlaintext + " bytes)");
		System.out.println("Largest chunk (max ptLen): " + pi.maxChunk + " bytes");
		System.out.println("Last chunk (ptLen): " + (pi.sawLast ? pi.lastChunkLen : -1));

		// Scheme overhead in payload: 4 (CSCH) + 16 (nonceBase) + 13 (header) + 16 (tag) per chunk
		final int preambleLen = 4 + ChunkedPoly1305Cipher.NONCE_BASE_LEN; // 20 bytes
		final int perChunkOverhead = ChunkedPoly1305Cipher.HEADER_LEN + ChunkedPoly1305Cipher.TAG_LEN; // 29 bytes
		long payloadOverhead = (pi.preambleOk ? preambleLen : 0) + (long) perChunkOverhead * pi.chunkCount;
		System.out.println("\nPayload overhead (public):");
		System.out.println("--------------------------");
		System.out.println("Preamble: " + (pi.preambleOk ? preambleLen : 0) + " bytes");
		System.out.println("Header+Tag per chunk: " + perChunkOverhead + " bytes");
		System.out.println("Total overhead in payload: " + human(payloadOverhead) + " (" + payloadOverhead + " bytes)");
		if (pi.totalPlaintext > 0) {
			double ratioOverPlain = (double) payloadOverhead / (double) pi.totalPlaintext;
			System.out.printf("Overhead/plaintext ratio: %.2f%%%n", ratioOverPlain * 100.0);
			double fracOnDisk = (double) payloadOverhead / Math.max(1.0, (double) (pi.headerSize + payloadOverhead + pi.totalPlaintext));
			System.out.printf("Fraction of overhead in on-disk payload: %.2f%%%n", fracOnDisk * 100.0);
		}

		// Sanity checks (public structure)
		System.out.println("\nStructural sanity (no password):");
		System.out.println("--------------------------------");
		System.out.println("Sequential seq continues (0..N-1): " + (pi.seqOk ? "OK" : "FAIL"));
		System.out.println("Flag 'last' present on the last chunk: " + (pi.sawLast && pi.lastOk ? "OK" : "FAIL"));
		System.out.println("ptLen within limit (" + header.chunkSize + "): " + (pi.sizeOk ? "OK" : "FAIL"));
		System.out.println("File ends exactly after the last tag: " + (pi.endedExactly ? "OK" : "FAIL"));
		System.out.println();

		// Optional: integrity/credentials verification with -k
		if (kFlag) {
			char[] password = null;
			try {
				password = promptPassword(false);

				System.out.println("\nVerifying integrity (by blocks) with the password...\n");
				boolean ok = verifyPasswordStreaming(inputFile, password, header);
				if (ok) {
					System.out.println("Integrity verified: OK");
				} else {
					System.out.println("Integrity verified: FAIL (wrong password or file is corrupted)");
				}
			} finally {
				wipe(password);
			}
		}
	}

	private static void handleBenchmark(String[] args) throws Exception {
		Map<String, Object> params = parseBenchmarkArgs(args);
		int compressLevel = (Integer) params.get("compressLevel");
		Long amount = (Long) params.get("amount"); // bytes to process if no -f
		@SuppressWarnings("unchecked")
			List<String> files = (List<String>) params.get("files");

		// Argon2 parameters for benchmark (configurable like encrypt)
		int memory = (Integer) params.get("memory");         // KiB
		int iterations = (Integer) params.get("iterations");
		int parallelism = (Integer) params.get("parallelism");
		if (memory <= 0) memory = DEFAULT_MEMORY;
		if (iterations <= 0) iterations = DEFAULT_ITERATIONS;
		if (parallelism <= 0) parallelism = DEFAULT_PARALLELISM;

		int chunkSize = params.get("chunk") != null ? (Integer) params.get("chunk") : DEFAULT_CHUNK_SIZE;
		int cipherId = (Integer) params.get("cipherId");

		System.out.println("Benchmark mode (no on-disk output)");
		System.out.println("-----------------------------------");
		System.out.println("Compression: " + (compressLevel > 0 ? ("Yes (GZIP, level " + compressLevel + ")") : "No"));
		System.out.println("Chunk size: " + human(chunkSize));
		System.out.println("Cipher: " + (cipherId == 1 ? "XChaCha20" : "QZE512"));
		System.out.println("KDF: Argon2id");
		System.out.println("Argon2 memory: " + formatArgon2Mem(memory) + " (" + memory + " KiB)");
		System.out.println("Argon2 iterations: " + iterations);
		System.out.println("Argon2 parallelism: " + parallelism);
		if (!files.isEmpty()) {
			System.out.println("Input: " + files);
		} else {
			System.out.println("Synthetic input size: " + human(amount));
		}
		System.out.println();

		// Public header with random salt and nonce (preamble will be emitted by the cipher)
		SecureRandom random = new SecureRandom();
		byte[] salt = new byte[SALT_LENGTH];
		byte[] nonce = new byte[NONCE_LENGTH];
		random.nextBytes(salt);
		random.nextBytes(nonce);

		FileHeader header  = new FileHeader();
		header.salt        = salt;
		header.nonce       = nonce;
		header.memory      = memory;
		header.iterations  = iterations;
		header.parallelism = parallelism;
		header.chunkSize   = chunkSize;
		header.cipherId    = cipherId;
		header.compressed  = (compressLevel > 0);

		ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
		writeHeader(headerBytes, header);
		byte[] headerData = headerBytes.toByteArray();

		// Derive keys using the configured Argon2 parameters
		Keys keys = null;
		byte[] macKeyPrime = null;
		try {
			char[] pwd = "benchmark-password".toCharArray(); // fixed for benchmarking only
			int encKeyLen = encKeyLen(header.cipherId);
			keys = deriveKeys(pwd, salt, memory, iterations, parallelism, encKeyLen);
			wipe(pwd);

			macKeyPrime = hmacSha256(keys.macKey, asciiBytes("ctx"), headerData);

			OutputStream sink = new NullOutputStream();
			// Write header into sink to fully simulate container structure
			sink.write(headerData);

			long t0 = System.nanoTime();
			OutputStream encOut = new ChunkedPoly1305Cipher.ChunkedEncryptingOutputStream(
				sink, keys.encKey, macKeyPrime, nonce, chunkSize, true, cipherId);

			if (!files.isEmpty()) {
				// No pre-hash in benchmark mode; feed directly
				createTarArchive(files, encOut, compressLevel, null);
			} else {
				// Synthetic data generator (no TAR)
				OutputStream out = encOut;
				byte[] buf = new byte[BUFFER_SIZE];
				random.nextBytes(buf);
				long toWrite = amount;
				while (toWrite > 0) {
					int chunk = (int) Math.min(buf.length, toWrite);
					out.write(buf, 0, chunk);
					toWrite -= chunk;
				}
				out.close(); // closes the encryption stream
			}
			long t1 = System.nanoTime();

			if (!files.isEmpty()) {
				System.out.println("Benchmark completed (TAR+Encrypt pipeline) in " + TransferStats.formatTime(t1 - t0));
			} else {
				long bytesProcessed = amount;
				double seconds = (t1 - t0) / 1_000_000_000.0;
				double mbps = (bytesProcessed / (1024.0 * 1024.0)) / Math.max(1e-9, seconds);
				System.out.printf("Processed %s in %s (throughput: %.2f MiB/s)%n",
								  human(bytesProcessed), TransferStats.formatTime(t1 - t0), mbps);
			}
		} finally {
			if (keys != null) keys.destroy();
			wipe(macKeyPrime);
			// headerData/salt/nonce are public
		}
	}

	private static void handleVerify(String[] args) throws Exception {
		if (args.length < 2) {
			System.err.println("Usage: verify <file.encf|.encf.partN>");
			return;
		}

		String inputFile = args[1];
		boolean ok = runVerify(inputFile);
		System.out.println(ok ? "Verification result: OK" : "Verification result: FAIL");
	}

	// Runs the container verification end-to-end and prints a per-file summary.
	private static boolean runVerify(String inputFile) throws Exception {
		System.out.println("Starting verification...");

		FileHeader header = readHeader(resolveFirstPartPath(inputFile));

		char[] password = null;
		Keys baseKeys = null;
		byte[] macKeyPrime = null;

		try {
			password = promptPassword(false);

			System.out.println();
			System.out.println("KDF: Argon2id");
			System.out.println("Argon2 memory: " + formatArgon2Mem(header.memory) + " (" + header.memory + " KiB)");
			System.out.println("Argon2 iterations: " + header.iterations);
			System.out.println("Argon2 parallelism: " + header.parallelism);
			System.out.println("Compression: " + (header.compressed ? "Yes (GZIP)" : "No"));
			System.out.println("Chunk size: " + human(header.chunkSize));
			System.out.println("Cipher: " + (header.cipherId == 1 ? "XChaCha20" : "QZE512"));
			System.out.println();

			int encKeyLen = encKeyLen(header.cipherId);
			baseKeys = deriveKeys(password, header.salt, header.memory, header.iterations, header.parallelism, encKeyLen);
			wipe(password); password = null;

			ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
			writeHeader(headerBytes, header);
			byte[] headerData = headerBytes.toByteArray();

			macKeyPrime = hmacSha256(baseKeys.macKey, asciiBytes("ctx"), headerData);

			List<File> parts = resolveParts(inputFile);
			int headerSize = headerData.length;

			InputStream payloadIn = new MultiPartPayloadInputStream(parts, headerSize);
			InputStream decIn = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
				payloadIn, baseKeys.encKey, macKeyPrime, header.nonce, header.chunkSize, true, header.cipherId);
			InputStream plainIn = header.compressed ? new GZIPInputStream(decIn) : decIn;

			return verifyTarStream(plainIn);
		} finally {
			wipe(macKeyPrime);
			if (baseKeys != null) baseKeys.destroy();
			wipe(password);
		}
	}

	// Verifies SHA-256 (from PAX) for each regular file in the TAR stream.
	// Prints a summary with counts and per-file error details.
	private static boolean verifyTarStream(InputStream tarInStream) throws IOException, NoSuchAlgorithmException {
		TarInputStream tar = new TarInputStream(tarInStream);
		TarEntry entry;

		int regularFilesSeen = 0, filesVerified = 0, errors = 0;
		boolean anyPaxSha = false;
		List<String> errorDetails = new ArrayList<>();

		byte[] buffer = new byte[BUFFER_SIZE];
		MessageDigest md = MessageDigest.getInstance("SHA-256"); // reuse per stream

		try {
			while ((entry = tar.getNextEntry()) != null) {
				if (entry.isDirectory()) continue;
				regularFilesSeen++;
				String name = entry.getName();
				String expected = entry.getExpectedSha256();

				if (expected == null || expected.trim().isEmpty()) {
					// No expected SHA in PAX: drain and record
					drainCurrentTarEntry(tar);
					errors++;
					errorDetails.add(name + ": missing PAX SHA256 metadata");
					continue;
				}
				anyPaxSha = true;

				byte[] expectedBytes = hexToBytes(expected.trim());
				if (expectedBytes == null) {
					// Invalid hex in PAX: drain entry and report
					drainCurrentTarEntry(tar);
					errors++;
					errorDetails.add(name + ": invalid PAX SHA256 (bad hex)");
					continue;
				}

				md.reset();
				byte[] actual = null;
				try {
					int r;
					while ((r = tar.read(buffer)) != -1) {
						md.update(buffer, 0, r);
					}
					actual = md.digest();

					// Constant-time compare of raw digests
					if (!ctEqual(actual, expectedBytes)) {
						errors++;
						errorDetails.add(name + ": integrity error (hash mismatch)");
					} else {
						filesVerified++;
					}
				} catch (IOException ioe) {
					// Re-synchronize the TAR stream on read errors and report
					try { drainCurrentTarEntry(tar); } catch (IOException ignore) {}
					errors++;
					errorDetails.add(name + ": read error (" + ioe.getMessage() + ")");
				} finally {
					// Best-effort wiping of sensitive temporaries
					if (actual != null) Arrays.fill(actual, (byte)0);
					Arrays.fill(expectedBytes, (byte)0);
				}
			}
		} finally {
			Arrays.fill(buffer, (byte)0);
			try { tar.close(); } catch (Throwable ignore) {}
		}

		if (!anyPaxSha) {
			System.out.println("Required PAX SHA256 metadata was not found in the TAR.");
			return false;
		}

		// Print summary
		System.out.println("\nVerification summary:");
		System.out.println("---------------------");
		System.out.println("Files (regular) seen: " + regularFilesSeen);
		System.out.println("Files verified (with PAX SHA256): " + filesVerified);
		System.out.println("Errors: " + errors);
		if (errors > 0) {
			System.out.println("\nFiles with errors:");
			for (String s : errorDetails) {
				System.out.println("- " + s);
			}
		}

		return errors == 0;
	}

	private static void printHelp() {
		System.out.println("FileCryptor v" + VERSION + " - Secure file encryption");
		System.out.println("============================================\n");

		System.out.println("ENCRYPT:");
		System.out.println("encrypt -o <output> -f <file1> [file2] ... [-m <memory>] [-i <iterations>] [-p <parallelism>] [-c <level>] [-s <size>] [-y [ask|always|never]] [--chunk <size>] [--cipher <qze512|xchacha20>] [--no-verify]");

		System.out.println("  -o  Output file (.encf will be added automatically)");
		System.out.println("  -f  Files/folders to encrypt");
		System.out.println("  -m  Argon2 memory in MiB (default: 500). Suffixes: K/M/G (base 1024). Without suffix, MiB is assumed.");
		System.out.println("  -i  Argon2 iterations (default: 10)");
		System.out.println("  -p  Argon2 parallelism (default: 4)");
		System.out.println("  -c  [level] Enable GZIP compression (0-9). If used without a value, level 9 is applied. Without -c, no compression.");
		System.out.println("  -s  Split file into parts (size per part). The first part contains the header.");
		System.out.println("  -y  Overwrite policy: ask|always|never (default: ask). If used without value, behaves as 'always'.");
		System.out.println("  --chunk  Chunk size (default: 1M)");
		System.out.println("  --cipher Stream cipher: 'qze512' (default) or 'xchacha20'");
		System.out.println("  --no-verify Skip post-encrypt verification (not recommended)\n");

		System.out.println("DECRYPT:");
		System.out.println("decrypt -o <dest> -f <file.encf|.encf.partN> [-l <file1> ...] [-t] [-y [ask|always|never]]");
		System.out.println("  -o  Output path:");
		System.out.println("      * Default mode: directory to extract files into");
		System.out.println("      * With -t: file path (.tar/.tar.gz) or a directory; if directory, the file will be named <dirName>.tar[.gz]");
		System.out.println("  -f  Encrypted file (.encf or .encf.partN)");
		System.out.println("  -l  Extract only specific files");
		System.out.println("  -t  Extract as .tar/.tar.gz file");
		System.out.println("  -y  Overwrite policy: ask|always|never (default: ask). If used without value, behaves as 'always'.\n");

		System.out.println("LIST (requires password, validates blocks as it reads):");
		System.out.println("list <file.encf|.encf.partN>\n");

		System.out.println("INFO:");
		System.out.println("info <file.encf|.encf.partN> [-k]          Shows information; with -k verifies blocks via MAC (no per-file SHA-256)\n");

		System.out.println("VERIFY:");
		System.out.println("verify <file.encf|.encf.partN> Verifies SHA-256 from PAX per file against decrypted content\n");

		System.out.println("BENCHMARK (no on-disk output):");
		System.out.println("benchmark [-f <fileOrDir>] [-a <size>] [-m <memory>] [-i <iterations>] [-p <parallelism>] [-c <level>] [--chunk <size>] [--cipher <qze512|xchacha20>]");
		System.out.println("  -f  Use an existing file/directory to process (TAR+Encrypt). No file is written.");
		System.out.println("  -a  Synthetic input size in MiB (default: 500). Suffixes: K/M/G (base 1024). Without suffix, MiB is assumed.");
		System.out.println("  -m  Argon2 memory in MiB (default: 500). Suffixes: K/M/G (base 1024). Without suffix, MiB is assumed.");
		System.out.println("  -i  Argon2 iterations (default: 10)");
		System.out.println("  -p  Argon2 parallelism (default: 4)");
		System.out.println("  -c  [level] Enable GZIP compression (0-9). If used without a value, level 9 is applied. Without -c, no compression.");
		System.out.println("  --chunk  Chunk size (default: 1M)");
		System.out.println("  --cipher Stream cipher: 'qze512' (default) or 'xchacha20'\n");

		System.out.println("OTHER:");
		System.out.println("help                           Shows this help");
	}

	/* Helpers to collect public payload info (no decryption, no password) */

	private static final class PublicPayloadInfo {
		long headerSize;

		boolean preambleOk;
		byte[] nonceBase16; // 16 bytes

		int chunkCount;
		long totalPlaintext;
		int maxChunk;
		int lastChunkLen;

		boolean seqOk = true;
		boolean lastOk = true;
		boolean sizeOk = true;
		boolean endedExactly = true;
		boolean sawLast = false;
	}

	private static PublicPayloadInfo collectPublicInfo(String inputFile, FileHeader header){

		PublicPayloadInfo pi = new PublicPayloadInfo();

		try {
			// Resolve parts to build the payload stream (starts after the public header)
			List<File> parts = resolveParts(inputFile);

			// Exact header size (re-serialized with the same version read)
			int headerSize = getHeaderSize(header);
			pi.headerSize = headerSize;

			// Open payload stream (starts after the header)
			// Ensure closing on exit
			try (InputStream payloadIn = new MultiPartPayloadInputStream(parts, headerSize)) {
				// Preamble
				byte[] magic = readN(payloadIn, 4);
				pi.preambleOk = (magic != null && ctEqual(magic, ChunkedPoly1305Cipher.MAGIC));
				pi.nonceBase16 = readN(payloadIn, ChunkedPoly1305Cipher.NONCE_BASE_LEN);

				long expectedSeq = 0;
				while (true) {
					byte[] hdr = readN(payloadIn, ChunkedPoly1305Cipher.HEADER_LEN);
					if (hdr == null) {
						// EOF before a new header: if 'last' was never seen, mark lastOk=false
						if (!pi.sawLast) {
							pi.lastOk = false;
							pi.endedExactly = false; // there was no 'last' and it ended
						}
						break;
					}

					long seq      = Pack.getLE64(hdr, 0);
					long ptLenU32 = Pack.getLE32(hdr, 8) & 0xFFFFFFFFL;
					if (ptLenU32 > Integer.MAX_VALUE) {
						pi.sizeOk = false; // impossible per design
					}
					if (header.chunkSize > 0 && ptLenU32 > (long) header.chunkSize) {
						pi.sizeOk = false;
					}
					int ptLen = (int) Math.min(ptLenU32, (long) Integer.MAX_VALUE);
					int flags = hdr[12] & 0xFF;

					if (seq != expectedSeq) pi.seqOk = false;
					if (ptLen < 0 || (header.chunkSize > 0 && ptLen > header.chunkSize)) pi.sizeOk = false;

					// Skip ciphertext and tag
					try {
						skipFully(payloadIn, ptLen);
						byte[] tag = readN(payloadIn, ChunkedPoly1305Cipher.TAG_LEN);
						if (tag == null) {
							pi.endedExactly = false;
							break;
						}
					} catch (EOFException eof) {
						pi.endedExactly = false;
						break;
					}

					// Statistics
					pi.chunkCount++;
					pi.totalPlaintext += (ptLen & 0xFFFFFFFFL);
					if (ptLen > pi.maxChunk) pi.maxChunk = ptLen;

					if ((flags & 1) == 1) {
						pi.sawLast = true;
						pi.lastChunkLen = ptLen;

						// Must be the last record. Check if it ended exactly here.
						byte[] extra = readN(payloadIn, 1);
						if (extra != null) {
							pi.endedExactly = false;
						}
						break;
					}

					expectedSeq = seq + 1;
				}
			}
		} catch (Exception ex) {
			// On unexpected error, mark sanity as failed but don't abort info
			pi.seqOk = false;
			pi.sizeOk = false;
			pi.lastOk = false;
			pi.endedExactly = false;
		}

		return pi;
	}

	// Resolve the first part path (base.encf or base.encf.part1) to read the public header.
	private static String resolveFirstPartPath(String inputPath) throws IOException {
		List<File> parts = resolveParts(inputPath);
		if (parts.isEmpty()) {
			throw new FileNotFoundException("No parts resolved for: " + inputPath);
		}
		return parts.get(0).getAbsolutePath();
	}

	private static byte[] readN(InputStream in, int n) throws IOException {
		if (n <= 0) return new byte[0];
		byte[] buf = new byte[n];
		int off = 0;
		while (off < n) {
			int r = in.read(buf, off, n - off);
			if (r < 0) break;
			off += r;
		}
		return (off == n) ? buf : null;
	}

	private static void skipFully(InputStream in, long n) throws IOException {
		if (n <= 0) return;
		byte[] buf = new byte[1 << 15];
		long left = n;
		while (left > 0) {
			int toRead = (int) Math.min(buf.length, left);
			int r = in.read(buf, 0, toRead);
			if (r == -1) throw new EOFException("Truncated while skipping " + n + " bytes");
			left -= r;
		}
	}

	/* Simple size formatter (binary, base 1024, fixed 2 decimals for >= KiB) */
	private static String human(long bytes) {
		String[] SIZE_UNITS_BIN = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
		if (bytes < 1024) {
			return bytes + " B";
		}
		int u = 0;
		double v = (double) bytes;
		while (u < SIZE_UNITS_BIN.length - 1 && v >= 1024.0) {
			v /= 1024.0;
			u++;
		}
		return String.format(Locale.ROOT, "%.2f %s", v, SIZE_UNITS_BIN[u]);
	}

	// Format memory in KiB to KiB/MiB/GiB (base 1024), up to 2 decimals.
	private static String formatArgon2Mem(long memoryKiB) {
		//final long KiB = 1L;
		final long MiB = 1024L;
		final long GiB = 1024L * 1024L;

		if (memoryKiB >= GiB) return fmt(memoryKiB, GiB, "GiB");
		if (memoryKiB >= MiB) return fmt(memoryKiB, MiB, "MiB");
		return memoryKiB + " KiB";
	}

	private static String fmt(long kib, long unitKib, String unit) {
		if (kib % unitKib == 0) return (kib / unitKib) + " " + unit;
		double v = kib / (double) unitKib;
		return String.format(Locale.ROOT, "%.2f %s", v, unit);
	}

	private static byte[] hmacSha256(byte[] key, byte[]... datas) {
		try {
			Mac hmac = Mac.getInstance("HmacSHA256");
			SecretKeySpec secretKey = new SecretKeySpec(key, "HmacSHA256");
			hmac.init(secretKey);

			for (byte[] data : datas) {
				hmac.update(data);
			}

			return hmac.doFinal();
		} catch (NoSuchAlgorithmException | InvalidKeyException e) {
			throw new RuntimeException("HMAC error: " + e.getMessage(), e);
		}
	}

	private static int encKeyLen(int cipherId) { return cipherId == 0 ? 64 : 32; }

	// ============== KDF: Argon2id ==============
	private static Keys deriveKeys(char[] password, byte[] salt, int memoryKB, int iterations, int parallelism, int encKeyLen) {
		if (memoryKB <= 0 || iterations <= 0 || parallelism <= 0) {
			throw new IllegalArgumentException(
				"Invalid Argon2 parameters (memoryKB=" + memoryKB + ", iterations=" + iterations + ", parallelism=" + parallelism + ")"
			);
		}
		final int totalLen = encKeyLen + MAC_KEY_LENGTH;

		byte[] out = new byte[totalLen];

		Argon2BytesGenerator.Argon2Parameters params =
			new Argon2BytesGenerator.Argon2Parameters.Builder()
			.withType(Argon2BytesGenerator.Argon2Parameters.ARGON2_id)
			.withVersion(Argon2BytesGenerator.Argon2Parameters.ARGON2_VERSION_13)
			.withMemoryAsKB(memoryKB)
			.withIterations(iterations)
			.withLanes(parallelism)
			.withSalt(salt)
			.build();

		Argon2BytesGenerator argon2 = new Argon2BytesGenerator();
		argon2.init(params);

		long start = System.nanoTime();
		argon2.generateBytes(password, out);
		long end = System.nanoTime();

		System.out.println("Time to derive keys with Argon2id: " + TransferStats.formatTime(end - start));
		System.out.println();

		byte[] encKey = Arrays.copyOfRange(out, 0, encKeyLen);
		byte[] macKey = Arrays.copyOfRange(out, encKeyLen, totalLen);

		wipe(out);
		params.clear();
		argon2.reset();
		return new Keys(encKey, macKey);
	}

	// ============== Streaming TAR ==============
	private static void createTarArchive(List<String> files, OutputStream out, int compressLevel, Map<File, String> preHashes) throws IOException {
		OutputStream stream = out;
		if (compressLevel > 0) {
			stream = new TunedGZIPOutputStream(stream, compressLevel); // 64 KiB + setLevel
		}

		TarOutputStream tar = new TarOutputStream(stream);

		// Sort inputs for stability
		List<File> inputs = new ArrayList<File>();
		for (String s : files) inputs.add(new File(s));
		Collections.sort(inputs, new Comparator<File>() {
			public int compare(File f1, File f2) {
				return f1.getPath().compareTo(f2.getPath());
			}
		});

		try {
			byte[] buffer = new byte[BUFFER_SIZE];
			for (File input : inputs) {
				if (!input.exists()) {
					System.err.println("Warning: skipping non-existent path: " + input.getPath());
					continue;
				}
				// Emit directories before children (handled recursively)
				addToTar(tar, input, "", preHashes, buffer);
			}
		} finally {
			tar.close(); // also closes GZIP (if any)
			if (preHashes != null) {
				preHashes.clear();
			}
		}
	}

	private static void addToTar(TarOutputStream tar, File file, String base, Map<File, String> preHashes, byte[] buffer) throws IOException {
		String entryName = (base.length() == 0) ? file.getName() : base + file.getName();

		// Normalize: "/" separators, no leading slash
		entryName = entryName.replace(File.separatorChar, '/');
		while (entryName.startsWith("/")) entryName = entryName.substring(1);

		if (file.isDirectory()) {
			// Write the directory entry (emit directory first)
			if (!entryName.endsWith("/")) entryName += "/";
			TarEntry dirEntry = new TarEntry(file, entryName); // use constructor with name
			dirEntry.setDirectory(true);
			tar.putNextEntry(dirEntry);

			File[] children = file.listFiles();
			if (children != null) {
				Arrays.sort(children);
				for (int i = 0; i < children.length; i++) {
					// Propagate the relative base
					addToTar(tar, children[i], entryName, preHashes, buffer);
				}
			}
		} else {
			// Regular file: force the relative name in the header and inject precomputed SHA-256 (if available)
			TarEntry entry = new TarEntry(file, entryName); // avoids absolute path
			if (preHashes != null) {
				try {
					// use canonical key consistently (collection and lookup)
					String sha = preHashes.get(file.getCanonicalFile());
					if (sha != null && !sha.isEmpty()) entry.setExpectedSha256(sha);
				} catch (IOException ignore) {
					// no SHA injection if canonical fails
				}
			}
			tar.putNextEntry(entry);

			try (FileInputStream in = new FileInputStream(file)) {
				int count;
				while ((count = in.read(buffer)) != -1) {
					tar.write(buffer, 0, count);
				}
				Arrays.fill(buffer, (byte)0);
			} catch (IOException ioe) {
				throw new IOException("Failed to add file to TAR (it may have changed while reading): " + file.getPath(), ioe);
			}
			tar.closeEntry();
		}
	}

	private static String normalizeTarSelector(String s) {
		if (s == null) return "";
		String t = s.replace('\\', '/');
		while (t.startsWith("/")) t = t.substring(1);
		return t.replaceAll("/{2,}", "/");
	}

	private static void extractTarArchiveFromStream(InputStream tarInStream, File destDir, List<String> selectedFiles, OverwritePolicy policy) throws IOException {
		if (!destDir.exists()) {
			if (!destDir.mkdirs()) {
				throw new IOException("Could not create destination directory: " + destDir.getAbsolutePath());
			}
		}

		// Resolve canonical root for path traversal checks
		final File destRoot = destDir.getCanonicalFile();

		TarInputStream tar = new TarInputStream(tarInStream);
		TarEntry entry;

		// Collect directory mtimes to apply after extraction
		final Map<File, Long> dirMtimes = new LinkedHashMap<File, Long>();

		try {
			while ((entry = tar.getNextEntry()) != null) {
				byte tf = entry.getTypeFlag();

				// Ignore special metadata and long names
				if (tf == 'x' || tf == 'g' || tf == 'L') {
					drainCurrentTarEntry(tar);
					continue;
				}

				// Defensive: skip symlinks and hardlinks to avoid unintended link creation
				if (tf == '2' /* SYMLINK */ || tf == '1' /* HARDLINK */) {
					System.out.println("Skipping " + (tf == '2' ? "symlink" : "hardlink") + ": " + entry.getName());
					drainCurrentTarEntry(tar);
					continue;
				}

				String name = entry.getName();

				// Optional selection filter (normalize trailing slashes for robust matching)
				if (selectedFiles != null && !selectedFiles.isEmpty()) {
					boolean found = false;
					String nameForMatch = name.endsWith("/") ? name.substring(0, name.length() - 1) : name;

					for (int i = 0; i < selectedFiles.size(); i++) {
						String selected = normalizeTarSelector(selectedFiles.get(i));
						String sel = selected.endsWith("/") ? selected.substring(0, selected.length() - 1) : selected;

						// Match exact file, directory, or any child under the directory
						if (nameForMatch.equals(sel) || nameForMatch.startsWith(sel + "/")) {
							found = true;
							break;
						}
					}
					if (!found) {
						// Drain payload without hashing
						drainCurrentTarEntry(tar);
						continue;
					}
				}

				// Normalize: some writers indicate directories only via trailing '/'
				boolean isDir = entry.isDirectory() || (name != null && name.endsWith("/"));
				if (isDir && name.endsWith("/")) {
					name = name.substring(0, name.length() - 1);
				}

				// Defensive: ignore malformed entries with negative size
				if (!isDir && entry.getSize() < 0) {
					System.out.println("Skipping malformed entry with negative size: " + name);
					drainCurrentTarEntry(tar);
					continue;
				}

				// Defensive: a directory should not have a payload; drain if a malformed TAR provides size > 0
				if (isDir && entry.getSize() > 0) {
					drainCurrentTarEntry(tar);
					continue;
				}

				// Also explicitly ignore special header artifacts, as a precaution
				if ("././@LongLink".equals(name) || (name != null && name.startsWith("PaxHeaders/"))) {
					// Drain payload without hashing
					drainCurrentTarEntry(tar);
					continue;
				}

				File file = new File(destDir, name);

				// Path traversal guard: ensure target is under destRoot
				File canonFile;
				try {
					canonFile = file.getCanonicalFile();
				} catch (IOException ioe) {
					// If we cannot canonicalize, skip safely
					if (!isDir) drainCurrentTarEntry(tar);
					continue;
				}
				if (!canonFile.toPath().startsWith(destRoot.toPath())) {
					System.err.println("Warning: skipping path outside extraction root: " + name);
					if (!isDir) drainCurrentTarEntry(tar);
					continue;
				}

				if (isDir) {
					// Ensure the directory exists, but DO NOT set lastModified now.
					// We will restore the desired timestamp at the very end.
					if (file.exists() && file.isFile()) {
						if (!file.delete()) {
							throw new IOException("Could not replace file with directory: " + file.getAbsolutePath());
						}
					}
					if (!file.exists() && !file.mkdirs()) {
						throw new IOException("Could not create directory: " + file.getAbsolutePath());
					}

					// Remember intended mtime for later restoration
					try {
						dirMtimes.put(file.getCanonicalFile(), entry.getModTime().getTime());
					} catch (IOException ioe) {
						dirMtimes.put(file.getAbsoluteFile(), entry.getModTime().getTime());
					}

					// Best-effort ownership and permissions on directories (POSIX)
					tryApplyPosixOwnership(file.toPath(), entry);
					tryApplyPosixPermissions(file.toPath(), entry.getMode());

					// Directories have no payload
					continue;
				}

				// Ensure parent directories
				File parent = file.getParentFile();
				if (parent != null && !parent.exists() && !parent.mkdirs()) {
					throw new IOException("Could not create parent directory: " + parent.getAbsolutePath());
				}

				// Overwrite-safe resolution for files
				Path desired = file.toPath().toAbsolutePath();
				Path finalDest = FileOverwrite.resolveDestination(desired, policy);

				// Write file (policy applied)
				try (OutputStream out = FileOverwrite.newOutputStream(finalDest, policy)) {
					// Copy and verify PAX SHA256
					tar.copyEntryContents(out);
				}

				// Apply file timestamp immediately
				long fileMtime = entry.getModTime().getTime();
				try {
					Files.setLastModifiedTime(finalDest, FileTime.fromMillis(fileMtime));
				} catch (Throwable ignore) {
					new File(finalDest.toString()).setLastModified(fileMtime);
				}

				// Best-effort ownership and permissions on files (POSIX)
				tryApplyPosixOwnership(finalDest, entry);
				tryApplyPosixPermissions(finalDest, entry.getMode());
			}
		} finally {
			try { tar.close(); } catch (Throwable ignore) {}
		}

		// Restore directory mtimes after extracting everything.
		// Apply in deepest-first order so parents are set last.
		List<Map.Entry<File, Long>> dirs = new ArrayList<Map.Entry<File, Long>>(dirMtimes.entrySet());
		Collections.sort(dirs, new Comparator<Map.Entry<File, Long>>() {
				private int depth(File f) {
					String p = f.getAbsolutePath();
					char sep = File.separatorChar;
					int d = 0;
					for (int i = 0; i < p.length(); i++) if (p.charAt(i) == sep) d++;
					return d;
				}
				public int compare(Map.Entry<File, Long> a, Map.Entry<File, Long> b) {
					return Integer.compare(depth(b.getKey()), depth(a.getKey())); // deeper first
				}
			});

		for (Map.Entry<File, Long> ent : dirs) {
			File d = ent.getKey();
			Long mt = ent.getValue();
			if (mt == null) continue;
			if (!d.exists() || !d.isDirectory()) continue;
			try {
				Files.setLastModifiedTime(d.toPath(), FileTime.fromMillis(mt));
			} catch (Throwable ignore) {
				d.setLastModified(mt);
			}
		}
	}

	/**
	 * Drain current TAR entry (payload + padding) using the stream's native helper.
	 */
	private static void drainCurrentTarEntry(TarInputStream tar) throws IOException {
		tar.skipEntry();
	}

	// ============== Verification (by blocks) ==============
	private static boolean verifyPasswordStreaming(String inputFile, char[] password, FileHeader header) throws Exception {
		Keys baseKeys = null;
		byte[] macKeyPrime = null;
		try {
			int encKeyLen = encKeyLen(header.cipherId);
			baseKeys = deriveKeys(password, header.salt, header.memory, header.iterations, header.parallelism, encKeyLen);

			ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
			writeHeader(headerBytes, header);
			byte[] headerData = headerBytes.toByteArray();
			macKeyPrime = hmacSha256(baseKeys.macKey, asciiBytes("ctx"), headerData);

			List<File> files = resolveParts(inputFile);
			int headerSize = headerData.length;

			InputStream payloadIn = new MultiPartPayloadInputStream(files, headerSize);
			InputStream decIn = new ChunkedPoly1305Cipher.ChunkedDecryptingInputStream(
				payloadIn, baseKeys.encKey, macKeyPrime, header.nonce, header.chunkSize, true, header.cipherId);

			byte[] buf = new byte[BUFFER_SIZE];
			try {
				while (true) {
					int r = decIn.read(buf);
					if (r == -1) break;
				}
				return true;
			} catch (ChunkedPoly1305Cipher.ChunkedDecryptingInputStream.AuthenticationException ae) {
				// Invalid credentials or corrupted file (MAC failure)
				return false;
			} catch (IOException ioe) {
				// Treat other I/O errors during verification as failure
				return false;
			} finally {
				Arrays.fill(buf, (byte)0);
				try { decIn.close(); } catch (IOException ignore) {}
			}
		} finally {
			if (baseKeys != null) baseKeys.destroy();
			wipe(macKeyPrime);
		}
	}

	// ============== Misc helpers ==============
	private static void copyStreamToFile(InputStream in, Path dest, OverwritePolicy policy) throws IOException {
		Path parent = dest.getParent();
		if (parent != null) Files.createDirectories(parent);
		// Resolve final path with overwrite policy
		Path finalDest = FileOverwrite.resolveDestination(dest, policy);
		System.out.println("Writing output to: " + finalDest.toString());
		byte[] buffer = new byte[BUFFER_SIZE];
		int count;
		try (OutputStream out = FileOverwrite.newOutputStream(finalDest, policy)) {
			while ((count = in.read(buffer)) != -1) {
				out.write(buffer, 0, count);
			}
		} finally {
			Arrays.fill(buffer, (byte)0);
			try { in.close(); } catch (IOException ignore) {}
		}
	}

	// Convert a TAR mode (0..07777) to POSIX permissions.
	private static Set<PosixFilePermission> modeToPosix(int mode) {
		Set<PosixFilePermission> perms = new java.util.HashSet<>();
		if ((mode & 0400) != 0) perms.add(PosixFilePermission.OWNER_READ);
		if ((mode & 0200) != 0) perms.add(PosixFilePermission.OWNER_WRITE);
		if ((mode & 0100) != 0) perms.add(PosixFilePermission.OWNER_EXECUTE);
		if ((mode & 0040) != 0) perms.add(PosixFilePermission.GROUP_READ);
		if ((mode & 0020) != 0) perms.add(PosixFilePermission.GROUP_WRITE);
		if ((mode & 0010) != 0) perms.add(PosixFilePermission.GROUP_EXECUTE);
		if ((mode & 0004) != 0) perms.add(PosixFilePermission.OTHERS_READ);
		if ((mode & 0002) != 0) perms.add(PosixFilePermission.OTHERS_WRITE);
		if ((mode & 0001) != 0) perms.add(PosixFilePermission.OTHERS_EXECUTE);
		return perms;
	}

	// Best-effort POSIX permission apply. Ignored if FS is not POSIX.
	private static void tryApplyPosixPermissions(Path path, int mode) {
		try {
			if (Files.getFileAttributeView(path, PosixFileAttributeView.class) != null) {
				Files.setPosixFilePermissions(path, modeToPosix(mode & 07777));
			}
		} catch (Throwable ignore) {}
	}

	// Best-effort ownership apply (by name). Uses uname/gname if available.
	private static void tryApplyPosixOwnership(Path path, TarEntry entry) {
		try {
			PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
			if (view == null) return; // not a POSIX filesystem
			UserPrincipalLookupService lookup = path.getFileSystem().getUserPrincipalLookupService();

			String uname = entry.getUname();
			if (uname != null && !uname.isEmpty()) {
				try {
					UserPrincipal owner = lookup.lookupPrincipalByName(uname);
					view.setOwner(owner);
				} catch (Exception ignore) {}
			}

			String gname = entry.getGname();
			if (gname != null && !gname.isEmpty()) {
				try {
					GroupPrincipal grp = lookup.lookupPrincipalByGroupName(gname);
					view.setGroup(grp);
				} catch (Exception ignore) {}
			}
		} catch (Throwable ignoreOuter) {}
	}

	private static byte[] hexToBytes(String s) {
		if (s == null) return null;
		String t = s.trim();
		if (t.length() != 64) return null; // 32 bytes -> 64 hex chars
		byte[] out = new byte[32];
		for (int i = 0; i < 32; i++) {
			int hi = Character.digit(t.charAt(2*i),   16);
			int lo = Character.digit(t.charAt(2*i+1), 16);
			if (hi < 0 || lo < 0) return null;
			out[i] = (byte) ((hi << 4) | lo);
		}
		return out;
	}

	private static String bytesToHex(byte[] bytes) {
		char[] out = new char[bytes.length * 2];
		for (int i = 0, j = 0; i < bytes.length; i++) {
			int v = bytes[i] & 0xFF;
			out[j++] = HEX_UPPER[v >>> 4];
			out[j++] = HEX_UPPER[v & 0x0F];
		}
		return new String(out);
	}

	private static long parseSizeString(String sizeStr) {
		String s = sizeStr.trim().toUpperCase(Locale.ROOT);
		long multiplier = 1024L * 1024L; // default: MB (MiB)
		if      (s.endsWith("K")) { multiplier = 1024L; s = s.substring(0, s.length() - 1); }
		else if (s.endsWith("M")) { multiplier = 1024L * 1024L; s = s.substring(0, s.length() - 1); }
		else if (s.endsWith("G")) { multiplier = 1024L * 1024L * 1024L; s = s.substring(0, s.length() - 1); }
		else if (s.endsWith("T")) { multiplier = 1024L * 1024L * 1024L * 1024L; s = s.substring(0, s.length() - 1); }
		long n = Long.parseLong(s);
		if (n < 0) throw new IllegalArgumentException("Negative size not allowed: " + sizeStr);
		try {
			return Math.multiplyExact(n, multiplier);
		} catch (ArithmeticException ex) {
			// clamp to Long.MAX_VALUE as a defensive fallback
			return Long.MAX_VALUE;
		}
	}

	private static byte[] asciiBytes(String s) {
		return s.getBytes(StandardCharsets.US_ASCII);
	}

	// ============== Argument parsing ==============
	private static Map<String, Object> parseEncryptArgs(String[] args) {
		Map<String, Object> params = new HashMap<String, Object>();
		params.put("memory", DEFAULT_MEMORY);
		params.put("iterations", DEFAULT_ITERATIONS);
		params.put("parallelism", DEFAULT_PARALLELISM);
		params.put("compressLevel", 0);
		params.put("files", new ArrayList<String>());
		params.put("overwritePolicy", OverwritePolicy.ASK);
		params.put("chunk", DEFAULT_CHUNK_SIZE);
		params.put("cipherId", 0);
		params.put("noVerify", Boolean.FALSE);

		for (int i = 1; i < args.length; i++) {
			String arg = args[i];

			if (arg.equals("-o") && i + 1 < args.length) {
				params.put("output", args[++i]);
			} else if (arg.equals("-f")) {
				@SuppressWarnings("unchecked")
					List<String> files = (List<String>) params.get("files");
				i++;
				while (i < args.length && !args[i].startsWith("-")) {
					files.add(args[i++]);
				}
				i--;
			} else if (arg.equals("-m") && i + 1 < args.length) {
				params.put("memory", (int) (parseSizeString(args[++i]) / 1024));
			} else if (arg.equals("-i") && i + 1 < args.length) {
				params.put("iterations", Integer.parseInt(args[++i]));
			} else if (arg.equals("-p") && i + 1 < args.length) {
				params.put("parallelism", Integer.parseInt(args[++i]));
			} else if (arg.equals("-c")) {
			int lvl = 9;
			if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
				try {
					lvl = Integer.parseInt(args[++i]);
				} catch (NumberFormatException ignore) {
				}
			}
			lvl = Math.max(0, Math.min(9, lvl));
			params.put("compressLevel", lvl);
			} else if (arg.equals("-s") && i + 1 < args.length) {
				params.put("splitSize", parseSizeString(args[++i]));
			} else if (arg.equals("-y")) {
				OverwritePolicy pol = OverwritePolicy.ASK;
				if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
					String v = args[++i].toLowerCase(Locale.ROOT);
					if (v.equals("always")) pol = OverwritePolicy.ALWAYS;
					else if (v.equals("never")) pol = OverwritePolicy.NEVER;
					else pol = OverwritePolicy.ASK;
				} else {
					// No value provided: interpret as ALWAYS (common CLI pattern)
					pol = OverwritePolicy.ALWAYS;
				}
				params.put("overwritePolicy", pol);
			} else if (arg.equals("--chunk") && i + 1 < args.length) {
				int cs = (int) Math.min(Integer.MAX_VALUE, parseSizeString(args[++i]));
				if (cs <= 0) cs = DEFAULT_CHUNK_SIZE;
				params.put("chunk", cs);
			} else if (arg.equals("--cipher") && i + 1 < args.length) {
				String v = args[++i].trim().toLowerCase(Locale.ROOT);
				int cid = 0;
				if (v.equals("xchacha20") || v.equals("xchacha")) cid = 1;
				else if (v.equals("qze512") || v.equals("default")) cid = 0;
				else throw new IllegalArgumentException("Unknown cipher: " + v + " (use 'qze512' or 'xchacha20')");
				params.put("cipherId", cid);
			} else if (arg.equals("--no-verify")) {
				params.put("noVerify", Boolean.TRUE);
			}
		}

		return params;
	}

	private static Map<String, Object> parseDecryptArgs(String[] args) {
		Map<String, Object> params = new HashMap<String, Object>();
		params.put("selectedFiles", new ArrayList<String>());
		params.put("asTar", Boolean.FALSE);
		params.put("overwritePolicy", OverwritePolicy.ASK);

		for (int i = 1; i < args.length; i++) {
			String arg = args[i];

			if (arg.equals("-o") && i + 1 < args.length) {
				params.put("output", args[++i]);
			} else if (arg.equals("-f") && i + 1 < args.length) {
				params.put("file", args[++i]);
			} else if (arg.equals("-l")) {
				@SuppressWarnings("unchecked")
					List<String> files = (List<String>) params.get("selectedFiles");
				i++;
				while (i < args.length && !args[i].startsWith("-")) {
					files.add(args[i++]);
				}
				i--;
			} else if (arg.equals("-t")) {
				params.put("asTar", Boolean.TRUE);
			} else if (arg.equals("-y")) {
				OverwritePolicy pol = OverwritePolicy.ASK;
				if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
					String v = args[++i].toLowerCase(Locale.ROOT);
					if (v.equals("always")) pol = OverwritePolicy.ALWAYS;
					else if (v.equals("never")) pol = OverwritePolicy.NEVER;
					else pol = OverwritePolicy.ASK;
				} else {
					pol = OverwritePolicy.ALWAYS;
				}
				params.put("overwritePolicy", pol);
			}
		}

		return params;
	}

	private static Map<String, Object> parseBenchmarkArgs(String[] args) {
		Map<String, Object> params = new HashMap<>();
		params.put("compressLevel", 0);
		params.put("amount", 500L * 1024L * 1024L);
		params.put("files", new ArrayList<String>());
		params.put("memory", DEFAULT_MEMORY);
		params.put("iterations", DEFAULT_ITERATIONS);
		params.put("parallelism", DEFAULT_PARALLELISM);
		params.put("chunk", DEFAULT_CHUNK_SIZE);
		params.put("cipherId", 0);

		for (int i = 1; i < args.length; i++) {
			String arg = args[i];
			if (arg.equals("-c")) {
				int lvl = 9;
				if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
					try {
						lvl = Integer.parseInt(args[++i]);
					} catch (NumberFormatException ignore) {
					}
				}
				lvl = Math.max(0, Math.min(9, lvl));
				params.put("compressLevel", lvl);
			} else if (arg.equals("-a") && i + 1 < args.length) {
				long size = parseSizeString(args[++i]);
				params.put("amount", size);
			} else if (arg.equals("-f") && i + 1 < args.length) {
				@SuppressWarnings("unchecked")
					List<String> lst = (List<String>) params.get("files");
				lst.add(args[++i]);
			} else if (arg.equals("-m") && i + 1 < args.length) {
				params.put("memory", (int) (parseSizeString(args[++i]) / 1024));
			} else if (arg.equals("-i") && i + 1 < args.length) {
				params.put("iterations", Integer.parseInt(args[++i]));
			} else if (arg.equals("-p") && i + 1 < args.length) {
				params.put("parallelism", Integer.parseInt(args[++i]));
			} else if (arg.equals("--chunk") && i + 1 < args.length) {
				int cs = (int) Math.min(Integer.MAX_VALUE, parseSizeString(args[++i]));
				if (cs <= 0) cs = DEFAULT_CHUNK_SIZE;
				params.put("chunk", cs);
			} else if (arg.equals("--cipher") && i + 1 < args.length) {
				String v = args[++i].trim().toLowerCase(Locale.ROOT);
				int cid = 0;
				if (v.equals("xchacha20") || v.equals("xchacha")) cid = 1;
				else if (v.equals("qze512") || v.equals("default")) cid = 0;
				else throw new IllegalArgumentException("Unknown cipher: " + v);
				params.put("cipherId", cid);
			}
		}
		return params;
	}

	// ============== File header handling (no file list) ==============
	private static class FileHeader {
		String version;
		byte[] salt;
		byte[] nonce;
		int memory;
		int iterations;
		int parallelism;
		int chunkSize;
		int cipherId;   // 0=QZE512 (default), 1=XChaCha20
		boolean compressed;
		long headerCRC;
	}

	private static void writeHeader(OutputStream out, FileHeader header) throws IOException {
		DataOutputStream data = new DataOutputStream(out);

		// Use the header's version when available to preserve compatibility across releases.
		String ver = (header.version != null) ? header.version : VERSION;

		data.write(MAGIC);
		data.writeUTF(ver);

		data.writeInt(header.salt.length);
		data.write(header.salt);

		data.writeInt(header.nonce.length);
		data.write(header.nonce);

		data.writeInt(header.memory);
		data.writeInt(header.iterations);
		data.writeInt(header.parallelism);
		data.writeInt(header.chunkSize);
		data.writeInt(header.cipherId);
		data.writeBoolean(header.compressed);

		// Recalculate CRC using exactly the same fields/values
		ByteArrayOutputStream temp = new ByteArrayOutputStream();
		DataOutputStream tempData = new DataOutputStream(temp);
		tempData.write(MAGIC);
		tempData.writeUTF(ver);
		tempData.writeInt(header.salt.length);
		tempData.write(header.salt);
		tempData.writeInt(header.nonce.length);
		tempData.write(header.nonce);
		tempData.writeInt(header.memory);
		tempData.writeInt(header.iterations);
		tempData.writeInt(header.parallelism);
		tempData.writeInt(header.chunkSize);
		tempData.writeInt(header.cipherId);
		tempData.writeBoolean(header.compressed);

		CRC32 crc = new CRC32();
		crc.update(temp.toByteArray());
		header.headerCRC = crc.getValue();

		data.writeLong(header.headerCRC);
	}

	private static FileHeader readHeader(String fileName) throws IOException {
		try (DataInputStream data = new DataInputStream(new FileInputStream(fileName))) {
			FileHeader header = new FileHeader();

			byte[] magic = new byte[4];
			data.readFully(magic);
			if (!ctEqual(magic, MAGIC)) {
				throw new IOException("Invalid file (wrong MAGIC)");
			}

			String version = data.readUTF();
			header.version = version;

			int saltLen = data.readInt();
			if (saltLen <= 0 || saltLen > 4096) throw new IOException("Invalid salt length in header: " + saltLen);
			header.salt = new byte[saltLen];
			data.readFully(header.salt);
			if (saltLen != SALT_LENGTH) System.err.println("Warning: salt in header = " + saltLen + " bytes (expected: " + SALT_LENGTH + ").");

			int nonceLen = data.readInt();
			if (nonceLen <= 0 || nonceLen > 1024) throw new IOException("Invalid nonce length in header: " + nonceLen);
			header.nonce = new byte[nonceLen];
			data.readFully(header.nonce);
			if (nonceLen != NONCE_LENGTH) System.err.println("Warning: nonce in header = " + nonceLen + " bytes (expected: " + NONCE_LENGTH + ").");

			header.memory      = data.readInt();
			header.iterations  = data.readInt();
			header.parallelism = data.readInt();

			header.chunkSize   = data.readInt();
			if (header.chunkSize <= 0) {
				throw new IOException("Invalid chunk size in header: " + header.chunkSize);
			}

			header.cipherId   = data.readInt();
			if (header.cipherId != 0 && header.cipherId != 1) {
				throw new IOException("Unsupported cipherId in header: " + header.cipherId + " (expected 0 or 1)");
			}
			header.compressed = data.readBoolean();
			header.headerCRC  = data.readLong();

			// Minimal sanity for Argon2 parameters (reject obviously invalid/corrupted values)
			if (header.memory <= 0) {
				throw new IOException("Invalid Argon2 memory in header: " + header.memory);
			}
			if (header.iterations <= 0) {
				throw new IOException("Invalid Argon2 iterations in header: " + header.iterations);
			}
			if (header.parallelism <= 0) {
				throw new IOException("Invalid Argon2 parallelism in header: " + header.parallelism);
			}

			// Recompute CRC
			ByteArrayOutputStream temp = new ByteArrayOutputStream();
			DataOutputStream tempData = new DataOutputStream(temp);
			tempData.write(MAGIC);
			tempData.writeUTF(header.version);
			tempData.writeInt(header.salt.length);
			tempData.write(header.salt);
			tempData.writeInt(header.nonce.length);
			tempData.write(header.nonce);
			tempData.writeInt(header.memory);
			tempData.writeInt(header.iterations);
			tempData.writeInt(header.parallelism);
			tempData.writeInt(header.chunkSize);
			tempData.writeInt(header.cipherId);
			tempData.writeBoolean(header.compressed);

			CRC32 crc = new CRC32();
			crc.update(temp.toByteArray());
			long expected = crc.getValue();
			if (expected != header.headerCRC) {
				throw new IOException("Invalid header CRC (expected=" +
									  String.format("%08X", expected) + ", found=" + String.format("%08X", header.headerCRC) + ")");
			}
			return header;
		}
	}

	// Resolve list of parts robustly. If a .partN name is given, validates gaps and presence.
	private static List<File> resolveParts(String inputPath) throws IOException {
		File first = new File(inputPath);
		if (!first.exists()) {
			throw new FileNotFoundException("Input file not found: " + first.getAbsolutePath());
		}

		List<File> files = new ArrayList<File>();

		String name = first.getName();
		int idx = name.lastIndexOf(".part");
		if (idx >= 0) {
			// Treat as multi-part: baseName + ".partN"
			String base = inputPath.substring(0, inputPath.lastIndexOf(".part"));
			Path dir = first.getParentFile() != null ? first.getParentFile().toPath() : Paths.get(".");
			String baseName = new File(base).getName();
			final Pattern pat = Pattern.compile(Pattern.quote(baseName) + "\\.part(\\d+)$");

			Map<Integer, File> byIndex = new TreeMap<>();
			int max = 0;
			boolean foundAny = false;

			// Scan directory for all matching parts
			try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
				for (Path p : ds) {
					String fn = p.getFileName().toString();
					Matcher m = pat.matcher(fn);
					if (m.find()) {
						foundAny = true;
						int n;
						try { n = Integer.parseInt(m.group(1)); } catch (NumberFormatException ex) { continue; }
						if (n <= 0) continue;
						File f = p.toFile();
						byIndex.put(n, f);
						if (n > max) max = n;
					}
				}
			}

			if (!foundAny) {
				throw new IOException("No parts found for base name: " + baseName + " (expected: " + baseName + ".part1, .part2, ...)");
			}
			if (!byIndex.containsKey(1)) {
				File parentDir = first.getParentFile();
				File expected = (parentDir != null)
					? new File(parentDir, baseName + ".part1")
					: new File(baseName + ".part1");
				throw new IOException("Missing first part: " + expected.getAbsolutePath());
			}

			// Validate gaps
			List<Integer> missing = new ArrayList<>();
			for (int n = 1; n <= max; n++) {
				if (!byIndex.containsKey(n)) missing.add(n);
			}
			if (!missing.isEmpty()) {
				StringBuilder sb = new StringBuilder();
				for (int i = 0; i < missing.size(); i++) {
					if (i > 0) sb.append(", ");
					sb.append(missing.get(i));
				}
				throw new IOException("Missing parts for base '" + baseName + "': " + sb + ". Ensure all parts are in the same directory.");
			}

			for (int n = 1; n <= max; n++) {
				files.add(byIndex.get(n));
			}
		} else {
			files.add(first);
		}

		return files;
	}

	/**
	 * Resolves the final output path for -t (asTar) mode:
	 * - If outputArg is a directory (existing or trailing separator), returns <dir>/<dirName>.tar[.gz].
	 * - Otherwise treats outputArg as a file path; if extension is missing, appends ".tar" or ".tar.gz".
	 */
	private static Path resolveTarOutputPath(String outputArg, boolean compressed) throws IOException {
		Path out = Paths.get(outputArg).toAbsolutePath();

		// Treat as directory if it exists and is a directory, or if the argument ends with a separator
		boolean looksLikeDir = Files.exists(out) ? Files.isDirectory(out)
			: outputArg.endsWith(File.separator) || outputArg.endsWith("/") || outputArg.endsWith("\\");

		if (looksLikeDir) {
			Files.createDirectories(out);
			// Base name from the directory itself
			String base = (out.getFileName() != null) ? out.getFileName().toString() : "output";
			if (base.isEmpty() || ".".equals(base)) base = "output";
			String ext = compressed ? ".tar.gz" : ".tar";
			return out.resolve(base + ext);
		} else {
			// File path: append extension if not present
			String name = (out.getFileName() != null) ? out.getFileName().toString() : "";
			String lower = name.toLowerCase(Locale.ROOT);
			boolean hasTarExt = lower.endsWith(".tar") || lower.endsWith(".tar.gz") || lower.endsWith(".tgz");
			if (!hasTarExt) {
				String ext = compressed ? ".tar.gz" : ".tar";
				out = out.resolveSibling(name + ext);
			}
			return out;
		}
	}

	private static int getHeaderSize(FileHeader header) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		writeHeader(out, header);
		return out.size();
	}

	// ============== Streams of parts (payload after the header) ==============
	private static class MultiPartPayloadInputStream extends InputStream {
		private final List<File> parts;
		private final int headerSize;

		private int index = -1;
		private FileInputStream currentIn = null;
		private long remainingInCurrent = 0;

		private final byte[] oneByte = new byte[1];

		MultiPartPayloadInputStream(List<File> parts, int headerSize) {
			this.parts = parts;
			this.headerSize = headerSize;
		}

		private boolean openNext() throws IOException {
			if (currentIn != null) {
				currentIn.close();
				currentIn = null;
			}
			while (true) {
				index++;
				if (index >= parts.size()) return false;

				File f = parts.get(index);
				currentIn = new FileInputStream(f);

				long startOffset = (index == 0) ? headerSize : 0;
				long endExclusive = f.length();
				long bytesToRead = Math.max(0, endExclusive - startOffset);

				// Skip startOffset
				long toSkip = startOffset;
				while (toSkip > 0) {
					long skipped = currentIn.skip(toSkip);
					if (skipped <= 0) {
						int one = currentIn.read();
						if (one == -1) throw new EOFException("EOF while skipping header region in part " + (index + 1));
						skipped = 1;
					}
					toSkip -= skipped;
				}

				remainingInCurrent = bytesToRead;
				if (remainingInCurrent == 0) {
					currentIn.close();
					currentIn = null;
					continue; // try next part
				}
				return true;
			}
		}

		@Override
		public int read() throws IOException {
			int r = read(oneByte, 0, 1);
			return (r == -1) ? -1 : (oneByte[0] & 0xFF);
		}

		@Override
		public int read(byte[] b, int off, int len) throws IOException {
			if (b == null) throw new NullPointerException();
			if (off < 0 || len < 0 || off > b.length - len) throw new IndexOutOfBoundsException();
			if (len == 0) return 0;

			int total = 0;
			while (len > 0) {
				if (remainingInCurrent == 0) {
					if (!openNext()) break;
				}
				int toRead = (int) Math.min(len, remainingInCurrent);
				int r = currentIn.read(b, off, toRead);
				if (r == -1) {
					remainingInCurrent = 0;
					if (!openNext()) break;
					continue;
				}
				off += r;
				len -= r;
				total += r;
				remainingInCurrent -= r;
				//if (total > 0) break;
			}
			return (total == 0) ? -1 : total;
		}

		@Override
		public void close() throws IOException {
			if (currentIn != null) currentIn.close();
			currentIn = null;
		}

		@Override
		public int available() throws IOException {
			if (currentIn == null) return 0;
			long rem = Math.max(0L, remainingInCurrent);
			return (int) Math.min(Integer.MAX_VALUE, rem);
		}
	}

	// ============== Overwrite-safe utilities ==============
	private static final class FileOverwrite {

		private FileOverwrite() {}

		/**
		 * Resolves a destination path according to the overwrite policy:
		 * - ALWAYS: returns the desired path (will be truncated if exists).
		 * - NEVER: returns the desired path if it does not exist, otherwise throws or returns an alternate name.
		 * - ASK: if exists, asks the user; on denial, proposes an alternate name.
		 */
		static Path resolveDestination(Path desired, OverwritePolicy policy) throws IOException {
			Objects.requireNonNull(desired, "desired");
			boolean exists = Files.exists(desired);

			switch (policy) {
				case ALWAYS:
					return desired;
				case NEVER:
					if (!exists) return desired;
					// Prefer a friendly alternate name
					return nextAvailable(desired);
				case ASK:
				default:
					if (!exists) return desired;
					boolean yes = confirmOverwriteInteractive("File already exists: " + desired + ". Overwrite? [y/N]: ");
					if (yes) return desired;
					return nextAvailable(desired);
			}
		}

		/**
		 * Opens an OutputStream for writing according to the policy:
		 * - ALWAYS/ASK (accepted): CREATE + TRUNCATE_EXISTING
		 * - NEVER: CREATE_NEW (fails if exists)
		 */
		static OutputStream newOutputStream(Path path, OverwritePolicy policy) throws IOException {
			switch (policy) {
				case NEVER:
					return Files.newOutputStream(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
				case ASK:
				case ALWAYS:
				default:
					return Files.newOutputStream(path, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
			}
		}

		/**
		 * Generates an alternate name using the pattern "name (n).ext".
		 */
		static Path nextAvailable(Path base) {
			String name = base.getFileName().toString();
			String parent = (base.getParent() != null) ? base.getParent().toString() : ".";
			int dot = name.lastIndexOf('.');
			String prefix, ext;

			if (dot > 0) {
				prefix = name.substring(0, dot);
				ext = name.substring(dot); // includes the dot
			} else {
				prefix = name;
				ext = "";
			}

			int idx = 1;
			while (true) {
				Path candidate = Paths.get(parent, String.format("%s (%d)%s", prefix, idx, ext));
				if (!Files.exists(candidate)) return candidate.toAbsolutePath();
				idx++;
			}
		}

		static boolean confirmOverwriteInteractive(String prompt) throws IOException {
			Console cons = System.console();
			if (cons != null) {
				String ans = cons.readLine(prompt);
				return isYes(ans);
			}
			System.err.print(prompt);
			BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
			String ans = br.readLine();
			return isYes(ans);
		}

		private static boolean isYes(String s) {
			if (s == null) return false;
			s = s.trim().toLowerCase(Locale.ROOT);
			return s.equals("y") || s.equals("yes") || s.equals("s") || s.equals("sim");
		}
	}

	// ============== Null sink for benchmark ==============
	private static final class NullOutputStream extends OutputStream {
		@Override public void write(int b) {}
		@Override public void write(byte[] b, int off, int len) {}
	}

	// ============== On-the-fly split output (temporary) ==============
	/**
	 * SplitOutputStream writes ".partN" files on the fly using a base path (typically ending with ".tmp").
	 * It respects ALWAYS overwrite policy for temporary artifacts and rolls to the next part when the current
	 * reaches splitSize. The first part will contain the header written by the caller.
	 */
	private static final class SplitOutputStream extends OutputStream {
		private final Path base;              // e.g., /path/file.encf.tmp
		private final long splitSize;

		private OutputStream current;
		private int partNum = 0;
		private long writtenInPart = 0;

		SplitOutputStream(Path base, long splitSize) throws IOException {
			if (splitSize <= 0) throw new IllegalArgumentException("splitSize must be > 0");
			this.base = base.toAbsolutePath();
			this.splitSize = splitSize;
			openNextPart(); // opens part1
		}

		private void openNextPart() throws IOException {
			closeCurrent();
			partNum++;
			writtenInPart = 0;
			Path partPath = Paths.get(base.toString() + ".part" + partNum);
			// ALWAYS overwrite temporary artifacts, regardless of user policy
			current = FileOverwrite.newOutputStream(partPath, OverwritePolicy.ALWAYS);
		}

		private void closeCurrent() throws IOException {
			if (current != null) {
				current.flush();
				current.close();
				current = null;
			}
		}

		@Override
		public void write(int b) throws IOException {
			if (writtenInPart >= splitSize) {
				openNextPart();
			}
			current.write(b);
			writtenInPart++;
		}

		@Override
		public void write(byte[] b, int off, int len) throws IOException {
			if (len == 0) return; // no-op (defensive)
			int remaining = len;
			int offset = off;
			while (remaining > 0) {
				if (writtenInPart >= splitSize) {
					openNextPart();
				}
				long space = splitSize - writtenInPart;
				int toWrite = (int) Math.min(space, remaining);
				current.write(b, offset, toWrite);
				writtenInPart += toWrite;
				offset += toWrite;
				remaining -= toWrite;
			}
		}

		@Override
		public void flush() throws IOException {
			if (current != null) current.flush();
		}

		@Override
		public void close() throws IOException {
			closeCurrent();
		}
	}

	// ============== Temporary artifacts helpers (split and non-split) ==============
	// Deletes tmp file or tmp parts
	private static void cleanupTemporaryArtifacts(Path tmpBase, boolean split) {
		try {
			if (split) {
				deleteSplitParts(tmpBase);
			} else {
				Files.deleteIfExists(tmpBase);
			}
		} catch (IOException ioe) {
			System.err.println("Warning: could not remove temporary artifact(s): " + ioe.getMessage());
		}
	}

	private static void renameSplitParts(Path tmpBase, Path finalBase) throws IOException {
		Map<Integer, Path> parts = listSplitParts(tmpBase);
		if (parts.isEmpty() || !parts.containsKey(1)) {
			throw new IOException("No temporary parts found for base: " + tmpBase);
		}
		for (Map.Entry<Integer, Path> e : parts.entrySet()) {
			int n = e.getKey();
			Path src = e.getValue();
			Path dst = Paths.get(finalBase.toString() + ".part" + n);
			Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
		}
	}

	private static void deleteSplitParts(Path tmpBase) throws IOException {
		Map<Integer, Path> parts = listSplitParts(tmpBase);
		for (Path p : parts.values()) {
			try { Files.deleteIfExists(p); } catch (IOException ignore) {}
		}
	}

	private static Map<Integer, Path> listSplitParts(Path base) throws IOException {
		Path dir = (base.getParent() != null) ? base.getParent() : Paths.get(".");
		String baseName = base.getFileName().toString();
		final Pattern pat = Pattern.compile(Pattern.quote(baseName) + "\\.part(\\d+)$");

		Map<Integer, Path> map = new TreeMap<>();
		try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
			for (Path p : ds) {
				String fn = p.getFileName().toString();
				Matcher m = pat.matcher(fn);
				if (m.find()) {
					try {
						int n = Integer.parseInt(m.group(1));
						if (n > 0) map.put(n, p.toAbsolutePath());
					} catch (NumberFormatException ignore) {}
				}
			}
		}
		return map;
	}

	// ============== Pre-hash of inputs (SHA-256) ==============
	private static final class HashStats {
		long totalBytes;
		long elapsedNanos;
		int filesCount;
		Map<File, String> hashes = new HashMap<>();
	}

	/**
	 * Pre-hash all regular files recursively and return a map File->SHA256 hex and stats.
	 * Uses canonical files as keys (collection and lookup are canonical).
	 */
	private static HashStats prehashInputs(List<String> inputs) {
		List<File> files = new ArrayList<>();
		for (String s : inputs) {
			File f = new File(s);
			if (!f.exists()) continue;
			collectFilesRecursively(f, files);
		}
		// Stable order
		Collections.sort(files, new Comparator<File>() {
			public int compare(File a, File b) { return a.getAbsolutePath().compareTo(b.getAbsolutePath()); }
		});
		HashStats hs = new HashStats();
		hs.filesCount = files.size();
		long t0 = System.nanoTime();

		byte[] buf = new byte[BUFFER_SIZE];
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			for (File f : files) {
				long len = f.length();
				hs.totalBytes += Math.max(0, len);
				try {
					String hex = sha256FileHex(f, buf, md);
					hs.hashes.put(f.getCanonicalFile(), hex); // canonical key
				} catch (IOException e) {
					// If canonical fails, skip SHA injection for this file later
				}
			}
		} catch(NoSuchAlgorithmException e) {
		} finally {
			Arrays.fill(buf, (byte)0);
		}
		long t1 = System.nanoTime();
		hs.elapsedNanos = (t1 - t0);
		return hs;
	}

	private static void collectFilesRecursively(File f, List<File> out) {
		if (!f.exists()) return;
		if (f.isDirectory()) {
			File[] children = f.listFiles();
			if (children != null) {
				for (File c : children) collectFilesRecursively(c, out);
			}
		} else if (f.isFile()) {
			out.add(f);
		}
	}

	private static String sha256FileHex(File file, byte[] buffer, MessageDigest md) {
		md.reset();
		try (InputStream in = new FileInputStream(file)) {
			int r;
			while ((r = in.read(buffer)) != -1) {
				md.update(buffer, 0, r);
			}
		} catch (IOException e) {
			return "";
		}
		byte[] dig = md.digest();
		char[] out = new char[dig.length * 2];
		for (int i = 0, j = 0; i < dig.length; i++) {
			int v = dig[i] & 0xFF;
			out[j++] = HEX_LOWER[v >>> 4];
			out[j++] = HEX_LOWER[v & 0x0F];
		}
		return new String(out);
	}

	// ============== Tuned GZIP (64 KiB buffer + setLevel) ==============
	// GZIPOutputStream with 64 KiB buffer and adjustable compression level (0..9)
	private static final class TunedGZIPOutputStream extends GZIPOutputStream {
		TunedGZIPOutputStream(OutputStream out, int level) throws IOException {
			super(out, BUFFER_SIZE);
			try { this.def.setLevel(level); } catch (Throwable ignore) {}
		}
	}
}