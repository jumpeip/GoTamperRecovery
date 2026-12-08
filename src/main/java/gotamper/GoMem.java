package gotamper;

import java.nio.charset.*;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;

/** Little-endian, pointer-size aware reads of program memory by raw virtual address. */
public class GoMem {

	public final Program program;
	public final Memory mem;
	public final int ptr;
	private final AddressSpace space;

	public GoMem(Program program) {
		this.program = program;
		this.mem = program.getMemory();
		this.ptr = program.getDefaultPointerSize();
		this.space = program.getAddressFactory().getDefaultAddressSpace();
	}

	public Address addr(long va) {
		try {
			return space.getAddress(va);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	public MemoryBlock block(long va) {
		Address a = addr(va);
		return a == null ? null : mem.getBlock(a);
	}

	/** True if va lies in any memory block (initialized or not). */
	public boolean mapped(long va) {
		return block(va) != null;
	}

	public boolean initialized(long va) {
		MemoryBlock b = block(va);
		return b != null && b.isInitialized();
	}

	public boolean executable(long va) {
		MemoryBlock b = block(va);
		return b != null && b.isExecute();
	}

	public long word(long va) throws MemoryAccessException {
		Address a = need(va);
		return ptr == 8 ? mem.getLong(a) : mem.getInt(a) & 0xFFFFFFFFL;
	}

	public long u32(long va) throws MemoryAccessException {
		return mem.getInt(need(va)) & 0xFFFFFFFFL;
	}

	public int i32(long va) throws MemoryAccessException {
		return mem.getInt(need(va));
	}

	public byte[] bytes(long va, int n) throws MemoryAccessException {
		byte[] b = new byte[n];
		if (mem.getBytes(need(va), b) != n) {
			throw new MemoryAccessException("short read at " + Long.toHexString(va));
		}
		return b;
	}

	private Address need(long va) throws MemoryAccessException {
		Address a = addr(va);
		if (a == null) {
			throw new MemoryAccessException("bad address " + Long.toHexString(va));
		}
		return a;
	}

	public byte[] wordBytes(long v) {
		byte[] b = new byte[ptr];
		for (int i = 0; i < ptr; i++) {
			b[i] = (byte) (v >>> (8 * i));
		}
		return b;
	}

	/**
	 * Decodes Go symbol bytes: UTF-8 when valid, otherwise byte-per-char (old linkers emit a raw
	 * 0xB7 for the middle dot in some generated names).
	 */
	public static String decode(byte[] b, int off, int len) {
		CharsetDecoder d = StandardCharsets.UTF_8.newDecoder()
				.onMalformedInput(CodingErrorAction.REPORT)
				.onUnmappableCharacter(CodingErrorAction.REPORT);
		try {
			return d.decode(java.nio.ByteBuffer.wrap(b, off, len)).toString();
		}
		catch (CharacterCodingException e) {
			return new String(b, off, len, StandardCharsets.ISO_8859_1);
		}
	}

	/** NUL terminated string inside an already-read table. */
	public static String cstr(byte[] table, int off) {
		if (off < 0 || off >= table.length) {
			return null;
		}
		int end = off;
		while (end < table.length && table[end] != 0) {
			end++;
		}
		return decode(table, off, end - off);
	}
}
