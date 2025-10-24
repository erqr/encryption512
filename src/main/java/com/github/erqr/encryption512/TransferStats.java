package com.github.erqr.encryption512;

import java.util.Locale;

public class TransferStats {

	public static void showStatistics(long timeNanos, long sizeBytes) {
		// Format time
		String formattedTime = formatTime(timeNanos);

		// Compute speed in bytes per second
		double seconds = timeNanos / 1_000_000_000.0;
		double speedBytes = (seconds > 0) ? sizeBytes / seconds : 0;

		// Format speed
		String formattedSpeed = formatSpeed(speedBytes);

		// Format size
		String formattedSize = formatSize(sizeBytes);

		// Display results
		System.out.println();
		System.out.println("=== Read/Write Statistics ===");
		System.out.println("Total size: " + formattedSize);
		System.out.println("Total time: " + formattedTime);
		System.out.println("Average speed: " + formattedSpeed);
		System.out.println();
	}

	private static String formatSpeed(double bytesPerSecond) {
		if (bytesPerSecond < 1024) {
			return String.format(Locale.ROOT, "%.2f B/s", bytesPerSecond);
		} else if (bytesPerSecond < 1024.0 * 1024.0) {
			return String.format(Locale.ROOT, "%.2f KiB/s", bytesPerSecond / 1024.0);
		} else if (bytesPerSecond < 1024.0 * 1024.0 * 1024.0) {
			return String.format(Locale.ROOT, "%.2f MiB/s", bytesPerSecond / (1024.0 * 1024.0));
		} else if (bytesPerSecond < 1024.0 * 1024.0 * 1024.0 * 1024.0) {
			return String.format(Locale.ROOT, "%.2f GiB/s", bytesPerSecond / (1024.0 * 1024.0 * 1024.0));
		} else {
			return String.format(Locale.ROOT, "%.2f TiB/s", bytesPerSecond / (1024.0 * 1024.0 * 1024.0 * 1024.0));
		}
	}

	public static String formatTime(long nanos) {
		if (nanos < 1_000) {
			return nanos + " ns";
		} else if (nanos < 1_000_000) {
			return String.format(Locale.ROOT, "%.2f us", nanos / 1_000.0);
		} else if (nanos < 1_000_000_000) {
			return String.format(Locale.ROOT, "%.2f ms", nanos / 1_000_000.0);
		} else if (nanos < 60_000_000_000L) {
			return String.format(Locale.ROOT, "%.2f s", nanos / 1_000_000_000.0);
		} else {
			long seconds = nanos / 1_000_000_000L;
			long minutes = seconds / 60L;
			seconds %= 60L;
			if (minutes < 60L) {
				return String.format(Locale.ROOT, "%d min %d s", minutes, seconds);
			}
			long hours = minutes / 60L;
			minutes %= 60L;
			return String.format(Locale.ROOT, "%d h %d min %d s", hours, minutes, seconds);
		}
	}

	private static String formatSize(long bytes) {
		if (bytes < 1024) {
			return bytes + " B";
		} else if (bytes < 1024L * 1024L) {
			return String.format(Locale.ROOT, "%.2f KiB", bytes / 1024.0);
		} else if (bytes < 1024L * 1024L * 1024L) {
			return String.format(Locale.ROOT, "%.2f MiB", bytes / (1024.0 * 1024.0));
		} else if (bytes < 1024L * 1024L * 1024L * 1024L) {
			return String.format(Locale.ROOT, "%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0));
		} else {
			return String.format(Locale.ROOT, "%.2f TiB", bytes / (1024.0 * 1024.0 * 1024.0 * 1024.0));
		}
	}

	// Alternative method that returns an object with the statistics
	public static class Statistics {
		public final String time;
		public final String speed;
		public final String size;

		public Statistics(String time, String speed, String size) {
			this.time = time;
			this.speed = speed;
			this.size = size;
		}

		@Override
		public String toString() {
			return String.format("Size: %s, Time: %s, Speed: %s",
								 size, time, speed);
		}
	}

	public static Statistics calculateStatistics(long timeNanos, long sizeBytes) {
		String formattedTime = formatTime(timeNanos);
		double seconds = timeNanos / 1_000_000_000.0;
		double speedBytes = (seconds > 0.0) ? sizeBytes / seconds : 0.0;
		String formattedSpeed = formatSpeed(speedBytes);
		String formattedSize = formatSize(sizeBytes);

		return new Statistics(formattedTime, formattedSpeed, formattedSize);
	}
}