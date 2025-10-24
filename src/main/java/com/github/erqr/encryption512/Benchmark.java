package com.github.erqr.encryption512;

import java.util.Locale;
import java.util.SplittableRandom;

/**
 * Microbenchmark for StreamCipher's keystream block generation.
 *
 * Measures:
 * - Warmup: 5,000 ms (default, configurable)
 * - Measurement: 10,000 ms (default, configurable)
 * - Throughput: bytes/s, ns/byte, average ns per 128-byte block
 * - Latency (per block): min, median, p90, p99 (ns)
 * - Cycles/byte (requires CPU frequency parameter)
 *
 * Notes:
 * - Single-threaded by design (focus on per-core performance).
 * - Reuses buffers; increments counter per block to avoid identical inputs.
 * - Forces GC before measurement if --gc=true.
 */
public final class Benchmark {

	private static final int BLOCK_SIZE   = 128;
	private static final int CHUNK_BYTES  = 1 << 16;

	public static void main(String[] args) throws Exception {
		Config cfg = Config.fromArgs(args);
		System.out.println("QZE512 Benchmark");
		System.out.println("  CPU freq       : " + formatHz(cfg.cpuHz));
		System.out.println("  Warmup         : " + cfg.warmupMs + " ms");
		System.out.println("  Measure        : " + cfg.measureMs + " ms");
		System.out.println("  Force GC       : " + cfg.forceGc);
		System.out.println("  Batch size     : " + cfg.batch);
		System.out.println("  Lat samples    : " + cfg.latSamples);
		System.out.println("  Seed           : 0x" + Long.toHexString(cfg.seed));
		System.out.println();

		runOne(0, cfg);

		System.out.println();

		System.out.println("XChaCha20 Benchmark");
		System.out.println("  CPU freq       : " + formatHz(cfg.cpuHz));
		System.out.println("  Warmup         : " + cfg.warmupMs + " ms");
		System.out.println("  Measure        : " + cfg.measureMs + " ms");
		System.out.println("  Force GC       : " + cfg.forceGc);
		System.out.println("  Batch size     : " + cfg.batch);
		System.out.println("  Lat samples    : " + cfg.latSamples);
		System.out.println("  Seed           : 0x" + Long.toHexString(cfg.seed));
		System.out.println();

		runOne(1, cfg);
	}

	private static void runOne(int id, Config cfg) throws Exception {
		// Deterministic inputs per rounds
		SplittableRandom rnd = new SplittableRandom(cfg.seed);
		byte[] key   = randBytes(rnd, id == 0 ? 64 : 32);
		byte[] label = randBytes(rnd,  8);
		byte[] nonce = randBytes(rnd, 24);
		byte[] chunk = new byte[CHUNK_BYTES];
		long[] ks    = new long[16];
		int chunkOff = 0;

		StreamCipher sc = id == 0 ? new QZE512(key.clone()) : new XChaCha20(key.clone());

		// Warmup
		long warmupEnd = System.nanoTime() + cfg.warmupMs * 1_000_000L;
		long counter = 0L;
		long sink = 0L;
		final int WARMUP_INNER = cfg.batch;

		// Warmup: generate into the 64 KiB chunk and sample a few bytes to prevent DCE
		while (System.nanoTime() < warmupEnd) {
			for (int i = 0; i < WARMUP_INNER; i++) {
				sc.generateKeystreamBlock(label, nonce, counter, chunk, chunkOff, ks);
				counter++;
				// Touch a few bytes from the just-written 128B block (avoid DCE)
				sink ^= sampleBytes(chunk, chunkOff);
				// Advance circular offset
				chunkOff += BLOCK_SIZE;
				if (chunkOff == CHUNK_BYTES) chunkOff = 0;
			}
		}

		// Optional GC before measurement
		if (cfg.forceGc) {
			forceGc();
		}

		// Measurement (throughput) with intermittent latency samples
		final long measureEnd = System.nanoTime() + cfg.measureMs * 1_000_000L;
		long start = System.nanoTime();
		long now;
		long blocks = 0;
		long bytes = 0;
		final int BATCH = cfg.batch;

		// Latency reservoir (fixed-size)
		final int MAX_SAMPLES = Math.max(1024, cfg.latSamples);
		long[] latNs = new long[MAX_SAMPLES];
		int latCount = 0;

		// Sample one op per 'latStride' operations for latency
		final int latStride = Math.max(16, BATCH); // sample ~ one per batch
		int sinceLastLat = 0;

		while ((now = System.nanoTime()) < measureEnd) {
			// Throughput batch
			for (int i = 0; i < BATCH; i++) {
				if (sinceLastLat >= latStride && latCount < MAX_SAMPLES) {
					// Latency sample: measure a single 128B block invocation
					long t0 = System.nanoTime();
					sc.generateKeystreamBlock(label, nonce, counter, chunk, chunkOff, ks);
					long t1 = System.nanoTime();
					latNs[latCount++] = (t1 - t0);
					sinceLastLat = 0;
				} else {
					sc.generateKeystreamBlock(label, nonce, counter, chunk, chunkOff, ks);
					sinceLastLat++;
				}
				counter++;
				blocks++;
				bytes += BLOCK_SIZE;

				// Touch a few bytes from the just-written block to keep work observable
				sink ^= sampleBytes(chunk, chunkOff);

				// Advance circular offset
				chunkOff += BLOCK_SIZE;
				if (chunkOff == CHUNK_BYTES) chunkOff = 0;
			}
		}
		long end = System.nanoTime();
		long elapsedNs = end - start;

		// Aggregate metrics
		double secs = elapsedNs / 1e9;
		double bps = bytes / secs;
		double nsPerByte = elapsedNs / (double) bytes;
		double nsPerBlock = elapsedNs / (double) blocks;
		double MBps  = bps / 1e6;
		double MiBps = bps / (1024.0 * 1024.0);

		double cyclesPerByte = (cfg.cpuHz * (elapsedNs / 1e9)) / bytes;

		LatStats ls = LatStats.of(latNs, latCount);

		// Report
		System.out.printf(Locale.US, "  Result checksum : 0x%016x%n", sink);
		System.out.printf(Locale.US, "  Throughput      : %.3f MB/s (%.3f MiB/s)%n", MBps, MiBps);
		System.out.printf(Locale.US, "  Avg ns/byte     : %.3f ns/byte%n", nsPerByte);
		System.out.printf(Locale.US, "  Avg ns/block    : %.1f ns per 128B block%n", nsPerBlock);
		System.out.printf(Locale.US, "  Cycles/byte     : %.3f (CPU @ %s)%n", cyclesPerByte, formatHz(cfg.cpuHz));

		if (latCount > 0) {
			System.out.println("  Latency per block (ns):");
			System.out.printf(Locale.US, "    min/median/p90/p99/max = %.1f / %.1f / %.1f / %.1f / %.1f%n",
							  (double) ls.min, (double) ls.p50, (double) ls.p90, (double) ls.p99, (double) ls.max);
		} else {
			System.out.println("  Latency: (no samples recorded)");
		}
	}

	// Sample a few bytes from a 128B block located at 'base' inside a buffer.
	private static final int[] taps = {0, 7, 31, 63, 95, 127};
	private static long sampleBytes(byte[] buf, int base) {
		// Taps within a 128B block (avoid scanning the whole block)
		long acc = 0;
		for (int i : taps) {
			acc = (acc << 8) ^ (buf[base + i] & 0xFFL);
		}
		return acc;
	}

	// Force a GC cycle (best-effort), then small sleep to let it settle.
	private static void forceGc() {
		try {
				System.gc();
				//System.runFinalization();
				Thread.sleep(100);
				System.gc();
				Thread.sleep(50);
		} catch (InterruptedException ie) {
				Thread.currentThread().interrupt();
		}
	}

	// ----- Helpers: config, stats, random, mix, parsing -----

	private static final class Config {
		final long cpuHz;
		final long warmupMs;
		final long measureMs;
		final boolean forceGc;
		final long seed;
		final int batch;
		final int latSamples;

		Config(long cpuHz, long warmupMs, long measureMs, boolean forceGc, long seed, int batch, int latSamples) {
				this.cpuHz = cpuHz;
				this.warmupMs = warmupMs;
				this.measureMs = measureMs;
				this.forceGc = forceGc;
				this.seed = seed;
				this.batch = batch;
				this.latSamples = latSamples;
		}

		static Config fromArgs(String[] args) {
				long cpuHz = parseFreq(findArg(args, "--cpu", "3.5GHz"));
				long warmupMs = parseLong(findArg(args, "--warmup-ms", "5000"));
				long measureMs = parseLong(findArg(args, "--measure-ms", "10000"));
				boolean gc = parseBoolean(findArg(args, "--gc", "true"));
				long seed = parseLong(findArg(args, "--seed", "0xC0FFEE"));
				int batch = (int) parseLong(findArg(args, "--batch", "256"));
				int latSamples = (int) parseLong(findArg(args, "--lat-samples", "32768"));
				return new Config(cpuHz, warmupMs, measureMs, gc, seed, batch, latSamples);
		}

		private static String findArg(String[] args, String key, String def) {
				for (String a : args) {
					if (a.startsWith(key + "=")) {
						return a.substring((key + "=").length());
					}
				}
				return def;
		}

		private static long parseLong(String s) {
				if (s.startsWith("0x") || s.startsWith("0X")) {
					return Long.parseUnsignedLong(s.substring(2), 16);
				}
				return Long.parseLong(s);
		}

		private static boolean parseBoolean(String s) {
				return "1".equals(s) || "true".equalsIgnoreCase(s) || "yes".equalsIgnoreCase(s);
		}

		private static long parseFreq(String s) {
				String v = s.trim().toLowerCase(Locale.ROOT);
				double mul = 1.0;
				if (v.endsWith("ghz")) { mul = 1e9; v = v.substring(0, v.length() - 3); }
				else if (v.endsWith("mhz")) { mul = 1e6; v = v.substring(0, v.length() - 3); }
				else if (v.endsWith("khz")) { mul = 1e3; v = v.substring(0, v.length() - 3); }
				else if (v.endsWith("hz")) { mul = 1.0; v = v.substring(0, v.length() - 2); }
				double x = Double.parseDouble(v);
				return Math.round(x * mul);
		}
	}

	private static final class LatStats {
		final long min, max, p50, p90, p99;

		private LatStats(long min, long max, long p50, long p90, long p99) {
				this.min = min; this.max = max; this.p50 = p50; this.p90 = p90; this.p99 = p99;
		}

		private static int pIndex(int n, double q) {
			// nearest-rank method (1-based): ceil(q * n), clamped to [1, n], then convert to 0-based
			int r = (int) Math.ceil(q * n);
			if (r < 1) r = 1;
			if (r > n) r = n;
			return r - 1;
		}

		static LatStats of(long[] a, int n) {
				if (n <= 0) return new LatStats(0, 0, 0, 0, 0);
				// Copy and partial sort (n can be up to latSamples)
				long[] b = new long[n];
				System.arraycopy(a, 0, b, 0, n);
				java.util.Arrays.sort(b);
				long min = b[0];
				long max = b[n - 1];
				long p50 = b[pIndex(n, 0.50)];
				long p90 = b[pIndex(n, 0.90)];
				long p99 = b[pIndex(n, 0.99)];
				return new LatStats(min, max, p50, p90, p99);
		}
	}

	private static byte[] randBytes(SplittableRandom rnd, int len) {
		byte[] out = new byte[len];
		int i = 0;
		while (i < len) {
				long x = rnd.nextLong();
				for (int k = 0; k < 8 && i < len; k++) {
					out[i++] = (byte) (x >>> (k * 8));
				}
		}
		return out;
	}

	private static String formatHz(long hz) {
		if (hz >= 1_000_000_000L) return String.format(Locale.US, "%.3f GHz", hz / 1e9);
		if (hz >= 1_000_000L)     return String.format(Locale.US, "%.3f MHz", hz / 1e6);
		if (hz >= 1_000L)         return String.format(Locale.US, "%.3f kHz", hz / 1e3);
		return hz + " Hz";
	}
}