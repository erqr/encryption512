/*
 * SPDX-License-Identifier: MIT
 *
 * This file includes code derived from the Bouncy Castle Java Distribution (MIT):
 *   Repository (mirror): https://github.com/bcgit/bc-java/tree/main
 *   Original path: core/src/main/java/org/bouncycastle/crypto/generators/Argon2BytesGenerator.java
 *   Upstream license: see LICENSES/BouncyCastle.md
 *
 * Modifications for FileCryptor:
 *   - Repackaged to: com.github.erqr.encryption512
 *   - Standalone adaptation (removed external BC API/provider dependencies)
 *   - Integrated alphazero/Blake2b (CC0-1.0) as the BLAKE2b digest for Argon2 H'
 *   - Added dependency-free Argon2Parameters and UTF-8 CharToByteConverter
 *   - Minor API/cleanup changes; preserved constants and algorithmic semantics
 *   - Erival Queiroz, 2025
 *
 * Third-party attributions:
 *   - alphazero/Blake2b — CC0-1.0 — https://github.com/alphazero/Blake2b
 *
 * Project-level license: MIT (see LICENSE). Third-party notices: THIRD_PARTY_LICENSES.md
 */
package com.github.erqr.encryption512;

import java.util.Arrays;

/**
 * Argon2 PBKDF - Based on the results of https://password-hashing.net/ and https://www.ietf.org/archive/id/draft-irtf-cfrg-argon2-03.txt
 */
public class Argon2BytesGenerator
{
	private static final int ARGON2_BLOCK_SIZE = 1024;
	private static final int ARGON2_QWORDS_IN_BLOCK = ARGON2_BLOCK_SIZE / 8;

	private static final int ARGON2_ADDRESSES_IN_BLOCK = 128;

	private static final int ARGON2_PREHASH_DIGEST_LENGTH = 64;
	private static final int ARGON2_PREHASH_SEED_LENGTH = 72;

	private static final int ARGON2_SYNC_POINTS = 4;

	/* Minimum and maximum number of lanes (degree of parallelism) */
	private static final int MIN_PARALLELISM = 1;
	private static final int MAX_PARALLELISM = (1 << 24) - 1;

	/* Minimum and maximum digest size in bytes */
	private static final int MIN_OUTLEN = 4;

	/* Minimum and maximum number of passes */
	private static final int MIN_ITERATIONS = 1;

	private static final long M32L = 0xFFFFFFFFL;

	private static final byte[] ZERO_BYTES = new byte[4];

	private Argon2Parameters parameters;
	private Block[] memory;
	private int segmentLength;
	private int laneLength;

	public Argon2BytesGenerator()
	{
	}

	/**
	 * Initialise the Argon2BytesGenerator from the parameters.
	 *
	 * @param parameters Argon2 configuration.
	 */
	public void init(Argon2Parameters parameters)
	{
		if (parameters.getVersion() != Argon2Parameters.ARGON2_VERSION_10 &&
			parameters.getVersion() != Argon2Parameters.ARGON2_VERSION_13)
		{
			throw new UnsupportedOperationException("unknown Argon2 version");
		}
		if (parameters.getType() != Argon2Parameters.ARGON2_d &&
			parameters.getType() != Argon2Parameters.ARGON2_i &&
			parameters.getType() != Argon2Parameters.ARGON2_id)
		{
			throw new UnsupportedOperationException("unknown Argon2 type");
		}

		if (parameters.getLanes() < MIN_PARALLELISM)
		{
			throw new IllegalStateException("lanes must be at least " + MIN_PARALLELISM);
		}
		else if (parameters.getLanes() > MAX_PARALLELISM)
		{
			throw new IllegalStateException("lanes must be at most " + MAX_PARALLELISM);
		}
		else if (parameters.getIterations() < MIN_ITERATIONS)
		{
			throw new IllegalStateException("iterations is less than: " + MIN_ITERATIONS);
		}

		this.parameters = parameters;

		// 2. Align memory size
		// Minimum memoryBlocks = 8L blocks, where L is the number of lanes
		int memoryBlocks = Math.max(parameters.getMemory(), 2 * ARGON2_SYNC_POINTS * parameters.getLanes());

		this.segmentLength = memoryBlocks / (ARGON2_SYNC_POINTS * parameters.getLanes());
		this.laneLength = segmentLength * ARGON2_SYNC_POINTS;

		// Ensure that all segments have equal length
		memoryBlocks = parameters.getLanes() * laneLength;

		this.memory = new Block[memoryBlocks];

		for (int i = 0; i < memory.length; i++)
		{
			memory[i] = new Block();
		}
	}

	public int generateBytes(char[] password, byte[] out)
	{
		return generateBytes(parameters.getCharToByteConverter().convert(password), out);
	}

	public int generateBytes(char[] password, byte[] out, int outOff, int outLen)
	{
		return generateBytes(parameters.getCharToByteConverter().convert(password), out, outOff, outLen);
	}

	public int generateBytes(byte[] password, byte[] out)
	{
		return generateBytes(password, out, 0, out.length);
	}

	public int generateBytes(byte[] password, byte[] out, int outOff, int outLen)
	{
		if (outLen < MIN_OUTLEN)
		{
			throw new IllegalStateException("output length less than " + MIN_OUTLEN);
		}

		byte[] tmpBlockBytes = new byte[ARGON2_BLOCK_SIZE];

		initialize(tmpBlockBytes, password, outLen);
		fillMemoryBlocks();
		digest(tmpBlockBytes, out, outOff, outLen);

		reset();

		return outLen;
	}

	// Clear memory.
	public void reset()
	{
		// Reset memory.
		if (null != memory)
		{
			for (int i = 0; i < memory.length; i++)
			{
				Block b = memory[i];
				if (null != b)
				{
					b.clear();
				}
			}
		}
	}

	private void fillMemoryBlocks()
	{
		FillBlock filler = new FillBlock();
		Position position = new Position();
		for (int pass = 0; pass < parameters.getIterations(); ++pass)
		{
			position.pass = pass;

			for (int slice = 0; slice < ARGON2_SYNC_POINTS; ++slice)
			{
				position.slice = slice;

				for (int lane = 0; lane < parameters.getLanes(); ++lane)
				{
					position.lane = lane;

					fillSegment(filler, position);
				}
			}
		}
	}

	private void fillSegment(FillBlock filler, Position position)
	{
		Block addressBlock = null, inputBlock = null;

		boolean dataIndependentAddressing = isDataIndependentAddressing(position);
		int startingIndex = getStartingIndex(position);
		int currentOffset = position.lane * laneLength + position.slice * segmentLength + startingIndex;
		int prevOffset = getPrevOffset(currentOffset);

		if (dataIndependentAddressing)
		{
			addressBlock = filler.addressBlock.clear();
			inputBlock = filler.inputBlock.clear();

			initAddressBlocks(filler, position, inputBlock, addressBlock);
		}

		final boolean withXor = isWithXor(position);

		for (int index = startingIndex; index < segmentLength; ++index)
		{
			long pseudoRandom = getPseudoRandom(filler, index, addressBlock, inputBlock, prevOffset, dataIndependentAddressing);
			int refLane = getRefLane(position, pseudoRandom);
			int refColumn = getRefColumn(position, index, pseudoRandom, refLane == position.lane);

			/* 2 Creating a new block */
			Block prevBlock = memory[prevOffset];
			Block refBlock = memory[((laneLength) * refLane + refColumn)];
			Block currentBlock = memory[currentOffset];

			if (withXor)
			{
				filler.fillBlockWithXor(prevBlock, refBlock, currentBlock);
			}
			else
			{
				filler.fillBlock(prevBlock, refBlock, currentBlock);
			}

			prevOffset = currentOffset;
			currentOffset++;
		}
	}

	private boolean isDataIndependentAddressing(Position position)
	{
		return (parameters.getType() == Argon2Parameters.ARGON2_i) ||
			(parameters.getType() == Argon2Parameters.ARGON2_id
				&& (position.pass == 0)
				&& (position.slice < ARGON2_SYNC_POINTS / 2)
			);
	}

	private void initAddressBlocks(FillBlock filler, Position position, Block inputBlock, Block addressBlock)
	{
		inputBlock.v[0] = intToLong(position.pass);
		inputBlock.v[1] = intToLong(position.lane);
		inputBlock.v[2] = intToLong(position.slice);
		inputBlock.v[3] = intToLong(memory.length);
		inputBlock.v[4] = intToLong(parameters.getIterations());
		inputBlock.v[5] = intToLong(parameters.getType());

		if ((position.pass == 0) && (position.slice == 0))
		{
			/* Don't forget to generate the first block of addresses: */
			nextAddresses(filler, inputBlock, addressBlock);
		}
	}

	private boolean isWithXor(Position position)
	{
		return !(position.pass == 0 || parameters.getVersion() == Argon2Parameters.ARGON2_VERSION_10);
	}

	private int getPrevOffset(int currentOffset)
	{
		if (currentOffset % laneLength == 0)
		{
			/* Last block in this lane */
			return currentOffset + laneLength - 1;
		}
		else
		{
			/* Previous block */
			return currentOffset - 1;
		}
	}

	private static int getStartingIndex(Position position)
	{
		if ((position.pass == 0) && (position.slice == 0))
		{
			return 2; /* we have already generated the first two blocks */
		}
		else
		{
			return 0;
		}
	}

	private void nextAddresses(FillBlock filler, Block inputBlock, Block addressBlock)
	{
		inputBlock.v[6]++;
		filler.fillBlock(inputBlock, addressBlock);
		filler.fillBlock(addressBlock, addressBlock);
	}

	/* 1.2 Computing the index of the reference block */
	/* 1.2.1 Taking pseudo-random value from the previous block */
	private long getPseudoRandom(FillBlock filler, int index, Block addressBlock, Block inputBlock, int prevOffset,
		boolean dataIndependentAddressing)
	{
		if (dataIndependentAddressing)
		{
			int addressIndex = index % ARGON2_ADDRESSES_IN_BLOCK;
			if (addressIndex == 0)
			{
				nextAddresses(filler, inputBlock, addressBlock);
			}
			return addressBlock.v[addressIndex];
		}
		else
		{
			return memory[prevOffset].v[0];
		}
	}

	private int getRefLane(Position position, long pseudoRandom)
	{
		int refLane = (int)(((pseudoRandom >>> 32)) % parameters.getLanes());

		if ((position.pass == 0) && (position.slice == 0))
		{
			/* Can not reference other lanes yet */
			refLane = position.lane;
		}
		return refLane;
	}

	private int getRefColumn(Position position, int index, long pseudoRandom, boolean sameLane)
	{
		int referenceAreaSize;
		int startPosition;

		if (position.pass == 0)
		{
			startPosition = 0;

			if (sameLane)
			{
				/* The same lane => add current segment */
				referenceAreaSize = position.slice * segmentLength + index - 1;
			}
			else
			{
				/* pass == 0 && !sameLane => position.slice > 0*/
				referenceAreaSize = position.slice * segmentLength + ((index == 0) ? (-1) : 0);
			}
		}
		else
		{
			startPosition = ((position.slice + 1) * segmentLength) % laneLength;

			if (sameLane)
			{
				referenceAreaSize = laneLength - segmentLength + index - 1;
			}
			else
			{
				referenceAreaSize = laneLength - segmentLength + ((index == 0) ? (-1) : 0);
			}
		}

		long relativePosition = pseudoRandom & 0xFFFFFFFFL;
		relativePosition = (relativePosition * relativePosition) >>> 32;
		relativePosition = referenceAreaSize - 1 - ((referenceAreaSize * relativePosition) >>> 32);

		return (int)(startPosition + relativePosition) % laneLength;
	}

	private void digest(byte[] tmpBlockBytes, byte[] out, int outOff, int outLen)
	{
		Block finalBlock = memory[laneLength - 1];

		/* XOR the last blocks */
		for (int i = 1; i < parameters.getLanes(); i++)
		{
			int lastBlockInLane = i * laneLength + (laneLength - 1);
			finalBlock.xorWith(memory[lastBlockInLane]);
		}

		finalBlock.toBytes(tmpBlockBytes);

		hash(tmpBlockBytes, out, outOff, outLen);
	}

	/**
	 * H' - hash - variable length hash function
	 */
	private void hash(byte[] input, byte[] out, int outOff, int outLen)
	{
		byte[] outLenBytes = new byte[4];
		Pack.intToLittleEndian(outLen, outLenBytes, 0);

		int blake2bLength = 64;

		if (outLen <= blake2bLength)
		{
			Blake2b.Digest blake = Blake2b.Digest.newInstance(outLen);

			blake.update(outLenBytes, 0, outLenBytes.length);
			blake.update(input, 0, input.length);
			blake.digest(out, outOff, outLen);
		}
		else
		{
			Blake2b.Digest digest = Blake2b.Digest.newInstance(blake2bLength);
			byte[] outBuffer = new byte[blake2bLength];

			/* V1 */
			digest.update(outLenBytes, 0, outLenBytes.length);
			digest.update(input, 0, input.length);
			digest.digest(outBuffer, 0, outBuffer.length);

			int halfLen = blake2bLength / 2, outPos = outOff;
			System.arraycopy(outBuffer, 0, out, outPos, halfLen);
			outPos += halfLen;

			int r = ((outLen + 31) / 32) - 2;

			for (int i = 2; i <= r; i++, outPos += halfLen)
			{
				/* V2 to Vr */
				digest = Blake2b.Digest.newInstance(blake2bLength);
				digest.update(outBuffer, 0, outBuffer.length);
				digest.digest(outBuffer, 0, outBuffer.length);

				System.arraycopy(outBuffer, 0, out, outPos, halfLen);
			}

			int lastLength = outLen - 32 * r;

			/* Vr+1 */
			digest = Blake2b.Digest.newInstance(lastLength);

			digest.update(outBuffer, 0, outBuffer.length);
			digest.digest(out, outPos, lastLength);
		}
	}

	private static void roundFunction(Block block,
									  int v0, int v1, int v2, int v3,
									  int v4, int v5, int v6, int v7,
									  int v8, int v9, int v10, int v11,
									  int v12, int v13, int v14, int v15)
	{
		final long[] v = block.v;

		F(v, v0, v4, v8, v12);
		F(v, v1, v5, v9, v13);
		F(v, v2, v6, v10, v14);
		F(v, v3, v7, v11, v15);

		F(v, v0, v5, v10, v15);
		F(v, v1, v6, v11, v12);
		F(v, v2, v7, v8, v13);
		F(v, v3, v4, v9, v14);
	}

	private static void F(long[] v, int aIdx, int bIdx, int cIdx, int dIdx) {
		long a = v[aIdx], b = v[bIdx], c = v[cIdx], d = v[dIdx];
		long t;

		// quarterRound(a, b, d, 32)
		t = (a & M32L) * (b & M32L);
		a += b + (t << 1);
		d = Long.rotateRight(d ^ a, 32);

		// quarterRound(c, d, b, 24)
		t = (c & M32L) * (d & M32L);
		c += d + (t << 1);
		b = Long.rotateRight(b ^ c, 24);

		// quarterRound(a, b, d, 16)
		t = (a & M32L) * (b & M32L);
		a += b + (t << 1);
		d = Long.rotateRight(d ^ a, 16);

		// quarterRound(c, d, b, 63)
		t = (c & M32L) * (d & M32L);
		c += d + (t << 1);
		b = Long.rotateRight(b ^ c, 63);

		v[aIdx] = a; v[bIdx] = b; v[cIdx] = c; v[dIdx] = d;
	}

//	private static void F(long[] v, int a, int b, int c, int d)
//	{
//		quarterRound(v, a, b, d, 32);
//		quarterRound(v, c, d, b, 24);
//		quarterRound(v, a, b, d, 16);
//		quarterRound(v, c, d, b, 63);
//	}

//	private static void quarterRound(long[] v, int x, int y, int z, int s)
//	{
//        fBlaMka(v, x, y);
//        rotr64(v, z, x, s);
//
//		long a = v[x], b = v[y], c = v[z];
//
//		a += b + 2 * (a & M32L) * (b & M32L);
//		c = Long.rotateRight(c ^ a, s);
//
//		v[x] = a;
//		v[z] = c;
//	}

	/*designed by the Lyra PHC team */
	/* a <- a + b + 2*aL*bL
	 * + == addition modulo 2^64
	 * aL = least 32 bit */
//    private static void fBlaMka(long[] v, int x, int y)
//    {
//        final long a = v[x], b = v[y];
//        final long ab = (a & M32L) * (b & M32L);
//
//        v[x] = a + b + 2 * ab;
//    }
//
//    private static void rotr64(long[] v, int x, int y, int s)
//    {
//        v[x] = Longs.rotateRight(v[x] ^ v[y], s);
//    }

	private void initialize(byte[] tmpBlockBytes, byte[] password, int outputLength)
	{
		/*
		 * H0 = H64(p, τ, m, t, v, y, |P|, P, |S|, S, |L|, K, |X|, X)
		 * -> 64 byte (ARGON2_PREHASH_DIGEST_LENGTH)
		 */

		Blake2b.Digest blake = Blake2b.Digest.newInstance(ARGON2_PREHASH_DIGEST_LENGTH);

		int[] values = { parameters.getLanes(), outputLength, parameters.getMemory(), parameters.getIterations(),
			parameters.getVersion(), parameters.getType() };

		Pack.intToLittleEndian(values, tmpBlockBytes, 0);
		blake.update(tmpBlockBytes, 0, values.length * 4);

		addByteString(tmpBlockBytes, blake, password);
		addByteString(tmpBlockBytes, blake, parameters.getSalt());
		addByteString(tmpBlockBytes, blake, parameters.getSecret());
		addByteString(tmpBlockBytes, blake, parameters.getAdditional());

		byte[] initialHashWithZeros = new byte[ARGON2_PREHASH_SEED_LENGTH];
		blake.digest(initialHashWithZeros, 0, ARGON2_PREHASH_DIGEST_LENGTH);

		fillFirstBlocks(tmpBlockBytes, initialHashWithZeros);
	}

	private static void addByteString(byte[] tmpBlockBytes, Blake2b.Digest digest, byte[] octets)
	{
		if (null == octets)
		{
			digest.update(ZERO_BYTES, 0, 4);
			return;
		}

		Pack.intToLittleEndian(octets.length, tmpBlockBytes, 0);
		digest.update(tmpBlockBytes, 0, 4);
		digest.update(octets, 0, octets.length);
	}

	/**
	 * (H0 || 0 || i) 72 byte -> 1024 byte
	 * (H0 || 1 || i) 72 byte -> 1024 byte
	 */
	private void fillFirstBlocks(byte[] tmpBlockBytes, byte[] initialHashWithZeros)
	{
		byte[] initialHashWithOnes = new byte[ARGON2_PREHASH_SEED_LENGTH];
		System.arraycopy(initialHashWithZeros, 0, initialHashWithOnes, 0, ARGON2_PREHASH_DIGEST_LENGTH);
//        Pack.intToLittleEndian(1, initialHashWithOnes, ARGON2_PREHASH_DIGEST_LENGTH);
		initialHashWithOnes[ARGON2_PREHASH_DIGEST_LENGTH] = 1;

		for (int i = 0; i < parameters.getLanes(); i++)
		{
			Pack.intToLittleEndian(i, initialHashWithZeros, ARGON2_PREHASH_DIGEST_LENGTH + 4);
			Pack.intToLittleEndian(i, initialHashWithOnes, ARGON2_PREHASH_DIGEST_LENGTH + 4);

			hash(initialHashWithZeros, tmpBlockBytes, 0, ARGON2_BLOCK_SIZE);
			memory[i * laneLength + 0].fromBytes(tmpBlockBytes);

			hash(initialHashWithOnes, tmpBlockBytes, 0, ARGON2_BLOCK_SIZE);
			memory[i * laneLength + 1].fromBytes(tmpBlockBytes);
		}
	}

	private long intToLong(int x)
	{
		return x & M32L;
	}

	private static class FillBlock
	{
		Block R = new Block();
		Block Z = new Block();

		Block addressBlock = new Block();
		Block inputBlock = new Block();

		private void applyBlake()
		{
			/* Apply Blake2 on columns of 64-bit words: (0,1,...,15) , then
			(16,17,..31)... finally (112,113,...127) */
			for (int i = 0; i < 8; i++)
			{

				int i16 = 16 * i;
				roundFunction(Z,
					i16, i16 + 1, i16 + 2,
					i16 + 3, i16 + 4, i16 + 5,
					i16 + 6, i16 + 7, i16 + 8,
					i16 + 9, i16 + 10, i16 + 11,
					i16 + 12, i16 + 13, i16 + 14,
					i16 + 15
				);
			}

			/* Apply Blake2 on rows of 64-bit words: (0,1,16,17,...112,113), then
			(2,3,18,19,...,114,115).. finally (14,15,30,31,...,126,127) */
			for (int i = 0; i < 8; i++)
			{

				int i2 = 2 * i;
				roundFunction(Z,
					i2, i2 + 1, i2 + 16,
					i2 + 17, i2 + 32, i2 + 33,
					i2 + 48, i2 + 49, i2 + 64,
					i2 + 65, i2 + 80, i2 + 81,
					i2 + 96, i2 + 97, i2 + 112,
					i2 + 113
				);
			}
		}

		private void fillBlock(Block Y, Block currentBlock)
		{
			Z.copyBlock(Y);
			applyBlake();
			currentBlock.xor(Y, Z);
		}

		private void fillBlock(Block X, Block Y, Block currentBlock)
		{
			R.xor(X, Y);
			Z.copyBlock(R);
			applyBlake();
			currentBlock.xor(R, Z);
		}

		private void fillBlockWithXor(Block X, Block Y, Block currentBlock)
		{
			R.xor(X, Y);
			Z.copyBlock(R);
			applyBlake();
			currentBlock.xorWith(R, Z);
		}
	}

	private static class Block
	{
		private static final int SIZE = ARGON2_QWORDS_IN_BLOCK;

		/* 128 * 8 Byte QWords */
		private final long[] v;

		private Block()
		{
			v = new long[SIZE];
		}

		void fromBytes(byte[] input)
		{
			if (input.length < ARGON2_BLOCK_SIZE)
			{
				throw new IllegalArgumentException("input shorter than blocksize");
			}

			Pack.littleEndianToLong(input, 0, v);
		}

		void toBytes(byte[] output)
		{
			if (output.length < ARGON2_BLOCK_SIZE)
			{
				throw new IllegalArgumentException("output shorter than blocksize");
			}

			Pack.longToLittleEndian(v, output, 0);
		}

		private void copyBlock(Block other)
		{
			System.arraycopy(other.v, 0, v, 0, SIZE);
		}

		private void xor(Block b1, Block b2)
		{
			long[] v0 = v, v1 = b1.v, v2 = b2.v;
			for (int i = 0; i < SIZE; i++)
			{
				v0[i] = v1[i] ^ v2[i];
			}
		}

		private void xorWith(Block b1)
		{
			long[] v0 = v, v1 = b1.v;
			for (int i = 0; i < SIZE; i++)
			{
				v0[i] ^= v1[i];
			}
		}

		private void xorWith(Block b1, Block b2)
		{
			long[] v0 = v, v1 = b1.v, v2 = b2.v;
			for (int i = 0; i < SIZE; i++)
			{
				v0[i] ^= v1[i] ^ v2[i];
			}
		}

		public Block clear()
		{
			Arrays.fill(v, 0);
			return this;
		}
	}

	private static class Position
	{
		int pass;
		int lane;
		int slice;

		Position()
		{
		}
	}

	public static class Argon2Parameters {
		// Versions
		public static final int ARGON2_VERSION_10 = 0x10;
		public static final int ARGON2_VERSION_13 = 0x13;

		// Types
		public static final int ARGON2_d = 0;
		public static final int ARGON2_i = 1;
		public static final int ARGON2_id = 2;

		private final int version;
		private final int type;
		private final int lanes;
		private final int memory;
		private final int iterations;

		private final byte[] salt;
		private final byte[] secret;
		private final byte[] additional;

		private final CharToByteConverter charToByteConverter;

		private Argon2Parameters(
			int version,
			int type,
			int lanes,
			int memory,
			int iterations,
			byte[] salt,
			byte[] secret,
			byte[] additional,
			CharToByteConverter converter
		) {
			this.version = version;
			this.type = type;
			this.lanes = lanes;
			this.memory = memory;
			this.iterations = iterations;
			this.salt = salt != null ? salt.clone() : null;
			this.secret = secret != null ? secret.clone() : null;
			this.additional = additional != null ? additional.clone() : null;
			this.charToByteConverter = converter != null ? converter : CharToByteConverter.UTF8;
		}

		public int getVersion() {
			return version;
		}

		public int getType() {
			return type;
		}

		public int getLanes() {
			return lanes;
		}

		public int getMemory() {
			return memory;
		}

		public int getIterations() {
			return iterations;
		}

		public byte[] getSalt() {
			return salt != null ? salt.clone() : null;
		}

		public byte[] getSecret() {
			return secret != null ? secret.clone() : null;
		}

		public byte[] getAdditional() {
			return additional != null ? additional.clone() : null;
		}

		public CharToByteConverter getCharToByteConverter() {
			return charToByteConverter;
		}

		public void clear()
		{
			Wipe.zero(salt);
			Wipe.zero(secret);
			Wipe.zero(additional);
		}

		public static class Builder {
			private int version = ARGON2_VERSION_13;
			private int type = ARGON2_id;
			private int lanes = 1;
			private int memory = 4096;
			private int iterations = 3;

			private byte[] salt;
			private byte[] secret;
			private byte[] additional;

			private CharToByteConverter converter = CharToByteConverter.UTF8;

			public Builder withVersion(int version) {
				this.version = version;
				return this;
			}

			public Builder withType(int type) {
				this.type = type;
				return this;
			}

			public Builder withLanes(int lanes) {
				this.lanes = lanes;
				return this;
			}

			public Builder withMemoryAsKB(int kib) {
				this.memory = kib;
				return this;
			}

			public Builder withIterations(int iterations) {
				this.iterations = iterations;
				return this;
			}

			public Builder withSalt(byte[] salt) {
				this.salt = salt != null ? salt.clone() : null;
				return this;
			}

			public Builder withSecret(byte[] secret) {
				this.secret = secret != null ? secret.clone() : null;
				return this;
			}

			public Builder withAdditional(byte[] additional) {
				this.additional = additional != null ? additional.clone() : null;
				return this;
			}

			public Builder withCharToByteConverter(CharToByteConverter converter) {
				this.converter = converter != null ? converter : CharToByteConverter.UTF8;
				return this;
			}

			public Argon2Parameters build() {
				return new Argon2Parameters(
					version, type, lanes, memory, iterations,
					salt, secret, additional, converter
				);
			}
		}
	}

	public static final class Wipe {

		private Wipe() {}

		public static void zero(byte[] a) {
			if (a == null) return;
			Arrays.fill(a, (byte) 0);
		}

		public static void zero(char[] a) {
			if (a == null) return;
			Arrays.fill(a, '\0');
		}

		public static void zero(int[] a) {
			if (a == null) return;
			Arrays.fill(a, 0);
		}

		public static void zero(long[] a) {
			if (a == null) return;
			Arrays.fill(a, 0L);
		}

		public static void zeroRange(byte[] a, int off, int len) {
			if (a == null) return;
			if (len == 0) return;
			if (off < 0 || len < 0 || off > a.length - len) {
				throw new ArrayIndexOutOfBoundsException("Invalid range");
			}
			Arrays.fill(a, off, off + len, (byte) 0);
		}

		public static void zeroRange(char[] a, int off, int len) {
			if (a == null) return;
			if (len == 0) return;
			if (off < 0 || len < 0 || off > a.length - len) {
				throw new ArrayIndexOutOfBoundsException("Invalid range");
			}
			Arrays.fill(a, off, off + len, '\0');
		}

		public static void zeroRange(int[] a, int off, int len) {
			if (a == null) return;
			if (len == 0) return;
			if (off < 0 || len < 0 || off > a.length - len) {
				throw new ArrayIndexOutOfBoundsException("Invalid range");
			}
			Arrays.fill(a, off, off + len, 0);
		}

		public static void zeroRange(long[] a, int off, int len) {
			if (a == null) return;
			if (len == 0) return;
			if (off < 0 || len < 0 || off > a.length - len) {
				throw new ArrayIndexOutOfBoundsException("Invalid range");
			}
			Arrays.fill(a, off, off + len, 0L);
		}
	}

	public static final class Utf8 {
		private Utf8() {}

		private static final String MALFORMED = "Malformed UTF-16 input";

		public static int encodedLength(char[] chars, int off, int len) {
			if (chars == null) throw new NullPointerException("chars");
			if (off < 0 || len < 0 || off > chars.length - len) {
				throw new ArrayIndexOutOfBoundsException("Invalid range");
			}
			long outLen = 0L;
			for (int i = 0; i < len; i++) {
				char c = chars[off + i];
				int add;
				if (c <= 0x7F) {
					add = 1;
				} else if (c <= 0x7FF) {
					add = 2;
				} else if (Character.isHighSurrogate(c)) {
					if (i + 1 >= len) {
						throw new IllegalArgumentException(MALFORMED);
					}
					char low = chars[off + i + 1];
					if (!Character.isLowSurrogate(low)) {
						throw new IllegalArgumentException(MALFORMED);
					}
					add = 4;
					i++;
				} else if (Character.isLowSurrogate(c)) {
					throw new IllegalArgumentException(MALFORMED);
				} else {
					add = 3;
				}
				outLen += add;
				if (outLen > Integer.MAX_VALUE) {
					throw new IllegalArgumentException("Encoded length overflow");
				}
			}
			return (int) outLen;
		}

		private static int encode(char[] chars, int off, int len, byte[] out, int outOff) {
			if (chars == null) throw new NullPointerException("chars");
			if (out == null) throw new NullPointerException("out");
			if (off < 0 || len < 0 || off > chars.length - len) {
				throw new ArrayIndexOutOfBoundsException("Invalid input range");
			}

			int required = encodedLength(chars, off, len);
			if (outOff < 0 || outOff > out.length - required) {
				throw new ArrayIndexOutOfBoundsException(
					"Not enough space in out for " + required + " bytes at offset " + outOff
				);
			}

			int p = outOff;
			try {
				for (int i = 0; i < len; i++) {
					char c = chars[off + i];
					if (c <= 0x7F) {
						out[p++] = (byte) c;
					} else if (c <= 0x7FF) {
						out[p++] = (byte) (0xC0 | (c >> 6));
						out[p++] = (byte) (0x80 | (c & 0x3F));
					} else if (Character.isHighSurrogate(c)) {
						if (i + 1 >= len) {
							throw new IllegalArgumentException(MALFORMED);
						}
						char low = chars[off + i + 1];
						if (!Character.isLowSurrogate(low)) {
							throw new IllegalArgumentException(MALFORMED);
						}
						int codePoint = Character.toCodePoint(c, low);
						out[p++] = (byte) (0xF0 | (codePoint >> 18));
						out[p++] = (byte) (0x80 | ((codePoint >> 12) & 0x3F));
						out[p++] = (byte) (0x80 | ((codePoint >> 6) & 0x3F));
						out[p++] = (byte) (0x80 | (codePoint & 0x3F));
						i++;
					} else if (Character.isLowSurrogate(c)) {
						throw new IllegalArgumentException(MALFORMED);
					} else {
						out[p++] = (byte) (0xE0 | (c >> 12));
						out[p++] = (byte) (0x80 | ((c >> 6) & 0x3F));
						out[p++] = (byte) (0x80 | (c & 0x3F));
					}
				}
				return p - outOff;
			} catch (RuntimeException e) {
				int written = p - outOff;
				if (written > 0) {
					Wipe.zeroRange(out, outOff, written);
				}
				if (e instanceof IllegalArgumentException && MALFORMED.equals(e.getMessage())) {
					throw e;
				}
				throw new IllegalArgumentException(MALFORMED, e);
			}
		}

		private static byte[] encodeToArray(char[] chars) {
			if (chars == null) throw new NullPointerException("chars");
			if (chars.length == 0) return new byte[0];
			int required = encodedLength(chars, 0, chars.length);
			byte[] out = new byte[required];
			encode(chars, 0, chars.length, out, 0);
			return out;
		}
	}

	public static interface CharToByteConverter {
		byte[] convert(char[] chars);

		CharToByteConverter UTF8 = new CharToByteConverter() {
			@Override
			public byte[] convert(char[] chars) {
				return Utf8.encodeToArray(chars);
			}
		};
	}
}