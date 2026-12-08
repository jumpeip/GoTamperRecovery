package gotamper;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/**
 * A runtime.moduledata record found by structure alone: no pclntab magic, no pcHeader pointer,
 * no section names and no buildinfo are needed.  Everything the protector may have wiped is
 * derived from the slices the runtime itself depends on (funcnametab, cutab, filetab, pctab,
 * pclntable, ftab, text bounds, textsectmap), which cannot be altered without breaking the
 * program.
 */
public class GoModule {

	public record Slice(long ptr, long len, long cap) {}

	public record TextSect(long vaddr, long end, long baseaddr) {}

	public record Func(long entry, String name) {}

	public final GoMem m;
	public final long addr;
	public final long[] w;
	public final GoLayout layout;

	public final Slice funcnametab, cutab, filetab, pctab, pclntable, ftab;
	public final long minpc, maxpc, text, etext, types, etypes;
	public final Slice textsectmap, typelinks, itablinks;
	public final List<TextSect> sects = new ArrayList<>();
	public final int nfunc;
	public final int hdrSize;
	/** Where pcHeader is (or, when wiped beyond recognition, where it will be rebuilt). */
	public final long pcHeader;
	/** How pcHeader was located: "moduledata", "back-reference" or "rebuilt". */
	public final String pcHeaderSource;

	private GoModule(GoMem m, long addr, long[] w, GoLayout layout) throws MemoryAccessException {
		this.m = m;
		this.addr = addr;
		this.w = w;
		this.layout = layout;
		funcnametab = slice(w, 1);
		cutab = slice(w, 4);
		filetab = slice(w, 7);
		pctab = slice(w, 10);
		pclntable = slice(w, 13);
		ftab = slice(w, 16);
		minpc = w[20];
		maxpc = w[21];
		text = w[22];
		etext = w[23];
		types = w[layout.types];
		etypes = w[layout.etypes];
		textsectmap = slice(w, layout.textsectmap);
		typelinks = layout.typelinks >= 0 ? slice(w, layout.typelinks) : null;
		itablinks = layout.itablinks >= 0 ? slice(w, layout.itablinks) : null;
		nfunc = (int) ftab.len - 1;
		hdrSize = layout.headerSize(m.ptr);
		int p = m.ptr;
		for (int i = 0; i < textsectmap.len; i++) {
			long e = textsectmap.ptr + 3L * p * i;
			sects.add(new TextSect(m.word(e), m.word(e + p), m.word(e + 2 * p)));
		}
		long[] h = locatePcHeader();
		pcHeader = h[0];
		pcHeaderSource = h[1] == 0 ? "moduledata" : h[1] == 1 ? "back-reference" : "rebuilt";
	}

	private static Slice slice(long[] w, int i) {
		return new Slice(w[i], w[i + 1], w[i + 2]);
	}

	// ------------------------------------------------------------------------------- scanning

	/** Scans every initialized, non-executable block; returns the modules found (first first). */
	public static List<GoModule> scan(GoMem m, TaskMonitor monitor) {
		List<GoModule> out = new ArrayList<>();
		int p = m.ptr;
		if (p != 4 && p != 8 || m.mem.isBigEndian()) {
			return out;
		}
		int need = GoLayout.SCAN_WORDS * p;
		for (MemoryBlock b : m.mem.getBlocks()) {
			if (monitor.isCancelled()) {
				break;
			}
			if (!b.isInitialized() || b.isExecute() || b.getSize() < need ||
				b.getSize() > Integer.MAX_VALUE - 16) {
				continue;
			}
			byte[] buf = new byte[(int) b.getSize()];
			try {
				b.getBytes(b.getStart(), buf);
			}
			catch (MemoryAccessException e) {
				continue;
			}
			long start = b.getStart().getOffset();
			ByteBuffer bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
			int first = (int) ((p - start % p) % p);
			long[] w = new long[GoLayout.SCAN_WORDS];
			for (int off = first; off + need <= buf.length; off += p) {
				// cheap rejects on the raw words before touching memory maps
				long ftnLen = rd(bb, off + 2 * p, p), ftnCap = rd(bb, off + 3 * p, p);
				if (ftnLen == 0 || ftnLen > ftnCap) {
					continue;
				}
				if (rd(bb, off + 16 * p, p) != rd(bb, off + 13 * p, p)) { // ftab == pclntable
					continue;
				}
				if (rd(bb, off + 5 * p, p) > rd(bb, off + 6 * p, p)) {
					continue;
				}
				for (int i = 0; i < w.length; i++) {
					w[i] = rd(bb, off + i * p, p);
				}
				if (!checkHead(m, w)) {
					continue;
				}
				for (GoLayout l : GoLayout.values()) {
					try {
						if (checkLayout(m, w, l)) {
							out.add(new GoModule(m, start + off, w.clone(), l));
							break;
						}
					}
					catch (MemoryAccessException e) {
						// not this layout
					}
				}
			}
		}
		return out;
	}

	private static long rd(ByteBuffer bb, int off, int p) {
		return p == 8 ? bb.getLong(off) : bb.getInt(off) & 0xFFFFFFFFL;
	}

	/** Invariants of words 0..31 that hold for every Go >= 1.16 (word 0 is not trusted). */
	static boolean checkHead(GoMem m, long[] w) {
		for (int i : new int[] { 1, 4, 7, 10, 13, 16 }) {
			long ptr = w[i], len = w[i + 1], cap = w[i + 2];
			if (len == 0 || len > cap || !m.initialized(ptr)) {
				return false;
			}
		}
		long ftn = w[1], cut = w[4], fil = w[7], pct = w[10], pcl = w[13];
		if (!(ftn < cut && cut < fil && fil < pct && pct < pcl)) {
			return false;
		}
		// tables are laid out back to back (cutab's len is bytes before 1.26, elements after)
		if (ftn + w[2] > cut || cut + w[5] > fil || fil + w[8] > pct) {
			return false;
		}
		long minpc = w[20], maxpc = w[21], text = w[22], etext = w[23];
		if (!(text <= minpc && minpc < maxpc && maxpc <= etext) || !m.mapped(text)) {
			return false;
		}
		return w[24] <= w[25] && w[26] <= w[27] && w[28] <= w[29] && w[30] <= w[31];
	}

	static boolean checkLayout(GoMem m, long[] w, GoLayout l) throws MemoryAccessException {
		long types = w[l.types], etypes = w[l.etypes];
		if (!(types < etypes) || !m.mapped(types)) {
			return false;
		}
		if (Long.compareUnsigned(w[l.end], w[31]) < 0) {
			return false;
		}
		if (l.covctrs >= 0 && Long.compareUnsigned(w[l.covctrs], w[l.covctrs + 1]) > 0) {
			return false;
		}
		if (l.typedesclen >= 0 && !(w[l.typedesclen] > 0 && w[l.typedesclen] <= etypes - types)) {
			return false;
		}
		if (l.gofunc >= 0 && !m.mapped(w[l.gofunc])) {
			return false;
		}
		long tp = w[l.textsectmap], tn = w[l.textsectmap + 1], tc = w[l.textsectmap + 2];
		if (tn < 1 || tn > 64 || tn != tc || !m.initialized(tp)) {
			return false;
		}
		// textsect{vaddr, end, baseaddr}: the first one starts at offset 0 of runtime.text
		if (m.word(tp) != 0 || m.word(tp + 2L * m.ptr) != w[22]) {
			return false;
		}
		if (l.typelinks >= 0) {
			for (int i : new int[] { l.typelinks, l.itablinks }) {
				if (w[i + 1] > w[i + 2] || (w[i + 1] != 0 && !m.initialized(w[i]))) {
					return false;
				}
			}
		}
		return true;
	}

	// ------------------------------------------------------------------------------ pcHeader

	/** {address, how} - see {@link #pcHeaderSource}. */
	private long[] locatePcHeader() {
		int p = m.ptr;
		long ftn = funcnametab.ptr;
		long hi = ftn - hdrSize; // header is followed by 0..N bytes of alignment padding
		long lo = hi - 256;
		if (w[0] >= lo && w[0] <= hi) {
			return new long[] { w[0], 0 };
		}
		int fno = layout.funcnameOffsetField(p);
		for (long h = hi - (hi % 4); h > lo; h -= 4) {
			try {
				if (m.word(h + fno) == ftn - h && m.word(h + fno + p) == cutab.ptr - h &&
					m.word(h + fno + 2 * p) == filetab.ptr - h) {
					return new long[] { h, 1 };
				}
			}
			catch (MemoryAccessException e) {
				break;
			}
		}
		// fully wiped: any start in [real start, hi] only overlays header + padding
		return new long[] { hi, 2 };
	}

	/** pcHeader.nfiles: number of distinct file offsets referenced from cutab. */
	public long countFiles() throws MemoryAccessException {
		long n = cutab.len;
		long bytes = cutab.ptr + 4 * n > filetab.ptr ? n : 4 * n;
		byte[] b = m.bytes(cutab.ptr, (int) (bytes - bytes % 4));
		ByteBuffer bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
		Set<Integer> s = new HashSet<>();
		while (bb.remaining() >= 4) {
			int v = bb.getInt();
			if (v != -1) {
				s.add(v);
			}
		}
		return s.size();
	}

	public int minLC() {
		String proc = m.program.getLanguage().getProcessor().toString().toLowerCase();
		if (proc.contains("arm") || proc.contains("aarch64") || proc.contains("mips") ||
			proc.contains("ppc") || proc.contains("powerpc") || proc.contains("loong")) {
			return 4;
		}
		if (proc.contains("risc")) {
			return 2;
		}
		return 1; // x86 / x86-64
	}

	/** The pcHeader bytes the Go linker writes for this module. */
	public byte[] expectedHeader(int minor) throws MemoryAccessException {
		int p = m.ptr;
		ByteBuffer bb = ByteBuffer.allocate(hdrSize).order(ByteOrder.LITTLE_ENDIAN);
		bb.putInt(layout.magic()).put((byte) 0).put((byte) 0).put((byte) minLC()).put((byte) p);
		put(bb, nfunc, p);
		put(bb, countFiles(), p);
		if (!layout.isGo116()) {
			put(bb, minor >= 26 ? 0 : text, p); // textStart, no longer stored since 1.26
		}
		for (Slice s : new Slice[] { funcnametab, cutab, filetab, pctab, pclntable }) {
			put(bb, s.ptr - pcHeader, p);
		}
		return bb.array();
	}

	private static void put(ByteBuffer bb, long v, int p) {
		if (p == 8) {
			bb.putLong(v);
		}
		else {
			bb.putInt((int) v);
		}
	}

	// ----------------------------------------------------------------------------- functions

	public long textAddr(long off) {
		if (sects.size() > 1) {
			for (TextSect s : sects) {
				if (off >= s.vaddr && off < s.end) {
					return s.baseaddr + off - s.vaddr;
				}
			}
		}
		return text + off;
	}

	/** Every function in ftab with its pclntab name (null when the name offset is broken). */
	public List<Func> functions() throws MemoryAccessException {
		int p = m.ptr;
		byte[] names = m.bytes(funcnametab.ptr, (int) funcnametab.len);
		int entSize = layout.isGo116() ? 2 * p : 8;
		ByteBuffer ft = ByteBuffer.wrap(m.bytes(ftab.ptr, (int) (ftab.len * entSize)))
				.order(ByteOrder.LITTLE_ENDIAN);
		List<Func> out = new ArrayList<>(nfunc);
		for (int i = 0; i < nfunc; i++) {
			long entry, funcoff;
			int nameOff;
			if (layout.isGo116()) {
				entry = rd(ft, i * entSize, p);
				funcoff = rd(ft, i * entSize + p, p);
				nameOff = m.i32(pclntable.ptr + funcoff + p);
			}
			else {
				entry = textAddr(ft.getInt(i * 8) & 0xFFFFFFFFL);
				funcoff = ft.getInt(i * 8 + 4) & 0xFFFFFFFFL;
				nameOff = m.i32(pclntable.ptr + funcoff + 4);
			}
			out.add(new Func(entry, GoMem.cstr(names, nameOff)));
		}
		return out;
	}

	// -------------------------------------------------------------------------- types, itabs

	/** _type.str offset: size, ptrdata (words), hash, tflag/align/fieldAlign/kind, equal, gcdata. */
	private int typeStrField() {
		return 4 * m.ptr + 8;
	}

	/** Name of the runtime type at va, or null. */
	public String typeName(long va) {
		try {
			int tflag = m.bytes(va + 2L * m.ptr + 4, 1)[0] & 0xFF;
			int off = m.i32(va + typeStrField());
			long n = types + off;
			byte[] v = m.bytes(n, 6); // flags byte, then the length
			int len, start;
			if (layout.isGo116() && v[1] == 0) { // Go 1.16: 2-byte big endian length
				len = ((v[1] & 0xFF) << 8) | (v[2] & 0xFF);
				start = 3;
			}
			else { // Go 1.17+: uvarint length
				len = 0;
				int k = 1;
				for (int shift = 0; k < 6; k++, shift += 7) {
					len |= (v[k] & 0x7F) << shift;
					if ((v[k] & 0x80) == 0) {
						break;
					}
				}
				start = k + 1;
			}
			if (len <= 0 || len > 4096) {
				return null;
			}
			String s = GoMem.decode(m.bytes(n + start, len), 0, len);
			if ((tflag & 2) != 0 && s.startsWith("*")) { // tflagExtraStar
				s = s.substring(1);
			}
			return s;
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	/** Addresses of the types listed in typelinks (empty for 1.27+, which dropped the table). */
	public List<Long> typelinkTypes() throws MemoryAccessException {
		List<Long> out = new ArrayList<>();
		if (typelinks == null || typelinks.len == 0) {
			return out;
		}
		ByteBuffer bb = ByteBuffer.wrap(m.bytes(typelinks.ptr, (int) (4 * typelinks.len)))
				.order(ByteOrder.LITTLE_ENDIAN);
		while (bb.remaining() >= 4) {
			out.add(types + (bb.getInt() & 0xFFFFFFFFL));
		}
		return out;
	}

	public List<Long> itabs() throws MemoryAccessException {
		List<Long> out = new ArrayList<>();
		if (itablinks == null) {
			return out;
		}
		for (int i = 0; i < itablinks.len; i++) {
			out.add(m.word(itablinks.ptr + (long) i * m.ptr));
		}
		return out;
	}
}
