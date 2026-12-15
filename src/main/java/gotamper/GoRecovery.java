package gotamper;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.task.TaskMonitor;

/**
 * Recovers the Go version and computes the bytes that undo the tampering: the pcHeader
 * (magic, pads, minLC, ptrSize, nfunc, nfiles, textStart, table offsets), the
 * moduledata.pcHeader pointer and the buildinfo header Ghidra and other tools key on.
 */
public class GoRecovery {

	public record Patch(long va, byte[] bytes, String what) {}

	public static final byte[] BUILDINFO_MAGIC =
		"ÿ Go buildinf:".getBytes(StandardCharsets.ISO_8859_1);

	/**
	 * Runtime functions that first appear in a minor version and exist in every later binary.
	 * The exported names after the first three survive garble -tiny, which removes unexported
	 * function names.
	 */
	static final Map<Integer, String[]> MARKERS = new TreeMap<>(Map.of(
		21, new String[] { "runtime.wbMove", "runtime.wbZero", "runtime.doInit1" },
		22, new String[] { "runtime.rand", "runtime.gdestroy", "runtime.randinit",
			"internal/chacha8rand.(*State).Init", "internal/chacha8rand.(*State).Refill" },
		23, new String[] { "runtime.itabInit", "runtime.popDefer", "runtime.getcallerfp",
			"internal/runtime/atomic.(*Uint64).Store", "internal/runtime/atomic.(*Int32).Store", "internal/runtime/exithook.Run" },
		24, new String[] { "runtime.buildGCMask", "runtime.unlock2Wake", "runtime.mallocgcLarge",
			"internal/runtime/maps.NewMap", "internal/runtime/maps.(*Iter).Init", "internal/runtime/maps.(*Iter).Next" },
		25, new String[] { "runtime.getCPUCount", "runtime.runCheckmark", "runtime.runFinalizers",
			"internal/runtime/maps.(*unhashableTypeError).Error", "internal/runtime/maps.unhashableTypeError.Error" },
		26, new String[] { "runtime.scanSpan", "runtime.gcEndWork", "runtime.scanObject",
			"internal/strconv.AppendInt", "internal/strconv.FormatInt", "internal/abi.BoundsDecode" },
		27, new String[] { "runtime.mutexevent", "runtime.mallocPanic", "runtime.addModuleItabs" }));

	private static final Pattern GOVER =
		Pattern.compile("go1\\.(\\d{1,2})(?:\\.(\\d{1,2}))?(?![0-9A-Za-z.])");

	public final GoMem m;
	public final GoModule mod;
	public final List<GoModule.Func> funcs;
	public String version;
	public String versionSource;
	public int minor;
	/** Start of the buildinfo record (start of .go.buildinfo, or of .data in PE), or -1. */
	public long buildinfo = -1;
	public String buildinfoVersion;
	/**
	 * Most function names don't look like Go names (pkg.Func): a go-strip style tool replaced
	 * them with random strings. Such names are not applied, and the version is only a guess.
	 */
	public final boolean namesScrambled;

	private GoRecovery(GoMem m, GoModule mod) throws MemoryAccessException {
		this.m = m;
		this.mod = mod;
		this.funcs = mod.functions();
		int named = 0, dotted = 0;
		for (GoModule.Func f : funcs) {
			if (f.name() != null && !f.name().isEmpty()) {
				named++;
				dotted += f.name().indexOf('.') >= 0 ? 1 : 0;
			}
		}
		this.namesScrambled = named >= 50 && 2 * dotted < named; // garble names keep the dot
	}

	/** The version came from neither buildinfo, version strings, nor readable names. */
	public boolean versionIsGuess() {
		return namesScrambled && "runtime function markers".equals(versionSource);
	}

	/** Finds the first module and works out the version; null if this is not a Go program. */
	public static GoRecovery analyze(Program program, String versionOverride, TaskMonitor monitor)
			throws MemoryAccessException {
		GoMem m = new GoMem(program);
		List<GoModule> mods = GoModule.scan(m, monitor);
		if (mods.isEmpty()) {
			return null;
		}
		GoRecovery r = new GoRecovery(m, mods.get(0));
		r.findBuildinfo();
		r.resolveVersion(versionOverride, monitor);
		return r;
	}

	// ------------------------------------------------------------------------------- version

	private void resolveVersion(String override, TaskMonitor monitor) {
		GoLayout l = mod.layout;
		if (override != null && !override.isBlank()) {
			setVersion(override.trim().startsWith("go") ? override.trim() : "go" + override.trim(),
				"user option");
			return;
		}
		if (buildinfoVersion != null && fits(buildinfoVersion)) {
			setVersion(buildinfoVersion, "buildinfo");
			return;
		}
		String s = versionFromStrings(monitor);
		if (s != null) {
			setVersion(s, "version string");
			return;
		}
		Set<String> names = new HashSet<>();
		for (GoModule.Func f : funcs) {
			names.add(f.name());
		}
		int v = l.minMinor;
		for (Map.Entry<Integer, String[]> e : MARKERS.entrySet()) {
			int k = e.getKey();
			if (k < l.minMinor || k > l.maxMinor) {
				continue;
			}
			int hits = 0;
			for (String n : e.getValue()) {
				hits += names.contains(n) ? 1 : 0;
			}
			if (hits >= 2) {
				v = k;
			}
		}
		setVersion("go1." + v, "runtime function markers");
	}

	private void setVersion(String v, String src) {
		version = v;
		versionSource = src;
		Matcher mt = Pattern.compile("go1\\.(\\d+)").matcher(v);
		minor = mt.find() ? Integer.parseInt(mt.group(1)) : mod.layout.minMinor;
	}

	private boolean fits(String v) {
		Matcher mt = Pattern.compile("^go1\\.(\\d+)").matcher(v);
		if (!mt.find()) {
			return false;
		}
		int k = Integer.parseInt(mt.group(1));
		return k >= mod.layout.minMinor && k <= mod.layout.maxMinor;
	}

	/** Most specific / most frequent "go1.N[.M]" in data whose minor fits the layout family. */
	private String versionFromStrings(TaskMonitor monitor) {
		Map<String, Integer> seen = new HashMap<>();
		for (MemoryBlock b : m.mem.getBlocks()) {
			if (monitor.isCancelled() || !b.isInitialized() || b.isExecute() ||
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
			Matcher mt = GOVER.matcher(new String(buf, StandardCharsets.ISO_8859_1));
			while (mt.find()) {
				if (fits(mt.group())) {
					seen.merge(mt.group(), 1, Integer::sum);
				}
			}
		}
		return seen.keySet()
				.stream()
				.max(Comparator.<String> comparingInt(s -> s.split("\\.").length)
						.thenComparingInt(seen::get))
				.orElse(null);
	}

	// ----------------------------------------------------------------------------- buildinfo

	/** Memory blocks whose (protector-renamed) names should be put back: block -> name. */
	public final Map<MemoryBlock, String> renames = new LinkedHashMap<>();

	private boolean isPE() {
		String f = m.program.getExecutableFormat();
		return f != null && f.contains("PE");
	}

	private void findBuildinfo() {
		for (String name : new String[] { ".go.buildinfo", "__go_buildinfo", ".data" }) {
			MemoryBlock b = m.mem.getBlock(name);
			if (b != null && b.isInitialized() && (!name.equals(".data") || isPE())) {
				buildinfo = b.getStart().getOffset();
				buildinfoVersion = readBuildinfoVersion();
				return;
			}
		}
		// ELF with renamed sections: a small data block starting with a (wiped) buildinfo
		// header that holds none of the runtime tables
		for (MemoryBlock b : m.mem.getBlocks()) {
			long va = b.getStart().getOffset();
			if (!b.isInitialized() || b.isExecute() || b.getSize() < 48 || b.getSize() > 1 << 20) {
				continue;
			}
			boolean holdsTables = false;
			for (long x : new long[] { mod.addr, mod.funcnametab.ptr(), mod.pcHeader,
				mod.types }) {
				holdsTables |= b.contains(m.addr(x));
			}
			if (holdsTables) {
				continue;
			}
			try {
				byte[] h = m.bytes(va, 48);
				boolean magicOrZero = Arrays.equals(Arrays.copyOf(h, 14), BUILDINFO_MAGIC) ||
					Arrays.equals(Arrays.copyOf(h, 14), new byte[14]);
				boolean pad = true;
				for (int i = 16; i < 32; i++) {
					pad &= h[i] == 0;
				}
				boolean str = (h[32] | h[33] | h[34] | h[35]) == 0 ||
					new String(h, 33, 4, StandardCharsets.ISO_8859_1).equals("go1.");
				if (magicOrZero && (h[14] == 0 || h[14] == m.ptr) && (h[15] == 0 || h[15] == 2) &&
					pad && str) {
					buildinfo = va;
					buildinfoVersion = readBuildinfoVersion();
					renames.put(b, ".go.buildinfo");
					break;
				}
			}
			catch (MemoryAccessException e) {
				// next
			}
		}
		if (!isPE()) {
			MemoryBlock p = m.mem.getBlock(m.addr(mod.pcHeader));
			if (p != null && p.getStart().getOffset() == mod.pcHeader &&
				!p.getName().endsWith("gopclntab")) {
				renames.put(p, ".gopclntab");
			}
		}
	}

	/** Puts the original section names back on renamed blocks (caller holds a transaction). */
	public List<String> applyRenames() {
		List<String> out = new ArrayList<>();
		for (Map.Entry<MemoryBlock, String> e : renames.entrySet()) {
			String old = e.getKey().getName();
			if (old.equals(e.getValue()) || m.mem.getBlock(e.getValue()) != null) {
				continue;
			}
			try {
				e.getKey().setName(e.getValue());
				out.add("block " + old + " renamed back to " + e.getValue());
			}
			catch (Exception ex) {
				out.add("could not rename block " + old + ": " + ex.getMessage());
			}
		}
		return out;
	}

	private record Varint(long value, int size) {}

	private static Varint uvarint(byte[] b, int off) {
		long x = 0;
		for (int i = 0, s = 0; i < 10 && off + i < b.length; i++, s += 7) {
			x |= (long) (b[off + i] & 0x7F) << s;
			if ((b[off + i] & 0x80) == 0) {
				return new Varint(x, i + 1);
			}
		}
		return new Varint(-1, 0);
	}

	/**
	 * Up to n bytes at va, stopping at the end of its memory block. A buildinfo section can be
	 * shorter than a fixed-size read (garble's ELF .go.buildinfo is 48 bytes).
	 */
	private byte[] upTo(long va, int n) throws MemoryAccessException {
		MemoryBlock b = m.mem.getBlock(m.addr(va));
		if (b == null) {
			throw new MemoryAccessException("unmapped " + Long.toHexString(va));
		}
		long left = b.getEnd().getOffset() - va + 1;
		return m.bytes(va, (int) Math.min(n, left));
	}

	/** Version from an intact buildinfo record, null if missing or tampered. */
	String readBuildinfoVersion() {
		try {
			byte[] h = m.bytes(buildinfo, 32);
			if (!Arrays.equals(Arrays.copyOf(h, 14), BUILDINFO_MAGIC)) {
				return null;
			}
			return inlineOrPointerVersion(h);
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	/** Version string stored after the 16-byte buildinfo header (whatever the magic says). */
	private String inlineOrPointerVersion(byte[] h) throws MemoryAccessException {
		if ((h[15] & 2) != 0 || mod.layout != GoLayout.V1_16) { // 1.18+: inline varint strings
			byte[] s = upTo(buildinfo + 32, 64);
			Varint v = uvarint(s, 0);
			if (v.size() == 0 || v.value() <= 0 || v.value() > 48 || v.size() + v.value() > s.length) {
				return null;
			}
			return new String(s, v.size(), (int) v.value(), StandardCharsets.ISO_8859_1);
		}
		long hdr = m.word(buildinfo + 16); // 1.16/1.17: pointer to the version string header
		long len = m.word(hdr + m.ptr);
		if (len <= 0 || len > 48) {
			return null;
		}
		return new String(m.bytes(m.word(hdr), (int) len), StandardCharsets.ISO_8859_1);
	}

	/** Bytes that make buildinfo parse again, or null if there is nothing safe to write. */
	private Patch buildinfoPatch() throws MemoryAccessException {
		if (buildinfo < 0 || versionIsGuess()) {
			// a guessed version written to buildinfo would switch Ghidra's Golang analyzer on,
			// and it applies the scrambled names over whatever Function ID found
			return null;
		}
		byte[] h = m.bytes(buildinfo, 32);
		boolean inline = mod.layout != GoLayout.V1_16 || (h[15] & 2) != 0;
		byte[] want = Arrays.copyOf(BUILDINFO_MAGIC, 16);
		want[14] = (byte) m.ptr;
		want[15] = (byte) (inline ? 2 : 0);
		if (buildinfoVersion != null && inline && !fits(buildinfoVersion)) {
			return rewriteVersion(want);
		}
		if (buildinfoVersion != null) {
			// intact (or already repaired in memory): header + version string as they are now,
			// so that a file export carries them over
			int n = inline ? 32 + uvarint(upTo(buildinfo + 32, 10), 0).size() +
				buildinfoVersion.length() : 16 + 2 * m.ptr;
			return new Patch(buildinfo, m.bytes(buildinfo, n), "buildinfo");
		}
		if (h[14] != 0 && h[14] != m.ptr) {
			return null; // does not look like a buildinfo header: never overwrite real data
		}
		String old = null;
		try {
			old = inlineOrPointerVersion(h);
		}
		catch (MemoryAccessException e) {
			// strings wiped too
		}
		if (old != null && old.startsWith("go1.")) {
			return new Patch(buildinfo, want, "buildinfo header (version " + old + " intact)");
		}
		if (!inline) {
			return null;
		}
		for (int i = 16; i < 32; i++) {
			if (h[i] != 0) {
				return null;
			}
		}
		byte[] v = version.getBytes(StandardCharsets.ISO_8859_1);
		byte[] blob = new byte[32 + 1 + v.length + 1];
		System.arraycopy(want, 0, blob, 0, 16);
		blob[32] = (byte) v.length;
		System.arraycopy(v, 0, blob, 33, v.length);
		// only overwrite if the old version string area is empty (wiped)
		byte[] cur = m.bytes(buildinfo + 32, blob.length - 32);
		Varint ov = uvarint(cur, 0);
		if (ov.value() != 0) {
			for (int i = 0; i < cur.length; i++) {
				if (cur[i] != 0) {
					return null;
				}
			}
		}
		return new Patch(buildinfo, blob, "buildinfo rebuilt (version " + version + ")");
	}

	/**
	 * buildinfo names a release the moduledata layout rules out (a planted decoy): put the
	 * recovered version in its place and keep the module info string that follows. Only
	 * written when the new record fits the old one, or the bytes it grows into are zero.
	 */
	private Patch rewriteVersion(byte[] want) throws MemoryAccessException {
		byte[] s = upTo(buildinfo + 32, 64);
		Varint ov = uvarint(s, 0);
		int afterVer = 32 + ov.size() + (int) ov.value();
		Varint mi = uvarint(upTo(buildinfo + afterVer, 10), 0);
		if (ov.size() == 0 || mi.size() == 0 || mi.value() < 0 || mi.value() > 1 << 20) {
			return null;
		}
		byte[] modinfo = m.bytes(buildinfo + afterVer, mi.size() + (int) mi.value());
		byte[] v = version.getBytes(StandardCharsets.ISO_8859_1);
		byte[] vlen = varintBytes(v.length);
		int oldLen = afterVer + modinfo.length;
		int newLen = 32 + vlen.length + v.length + modinfo.length;
		if (newLen > oldLen) {
			for (byte b : m.bytes(buildinfo + oldLen, newLen - oldLen)) {
				if (b != 0) {
					return null;
				}
			}
		}
		byte[] blob = new byte[Math.max(oldLen, newLen)];
		System.arraycopy(want, 0, blob, 0, 16);
		System.arraycopy(vlen, 0, blob, 32, vlen.length);
		System.arraycopy(v, 0, blob, 32 + vlen.length, v.length);
		System.arraycopy(modinfo, 0, blob, 32 + vlen.length + v.length, modinfo.length);
		return new Patch(buildinfo, blob,
			"buildinfo version " + buildinfoVersion + " contradicts the moduledata layout, " +
				"replaced with " + version);
	}

	private static byte[] varintBytes(long x) {
		java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
		do {
			int c = (int) (x & 0x7F);
			x >>>= 7;
			o.write(c | (x != 0 ? 0x80 : 0));
		}
		while (x != 0);
		return o.toByteArray();
	}

	// ---------------------------------------------------------------------------------- plan

	/** True when the pcHeader at its location is already well formed and consistent. */
	public boolean headerIntact() {
		try {
			byte[] h = m.bytes(mod.pcHeader, mod.hdrSize);
			int magic = (h[0] & 0xFF) | (h[1] & 0xFF) << 8 | (h[2] & 0xFF) << 16 | h[3] << 24;
			if (magic != mod.layout.magic() || h[4] != 0 || h[5] != 0 || h[7] != m.ptr) {
				return false;
			}
			int fno = mod.layout.funcnameOffsetField(m.ptr);
			return m.word(mod.pcHeader + fno) == mod.funcnametab.ptr() - mod.pcHeader &&
				m.word(mod.pcHeader + 8) == mod.nfunc;
		}
		catch (MemoryAccessException e) {
			return false;
		}
	}

	/** Desired bytes for every repairable item (whether or not memory already holds them). */
	public List<Patch> desired() throws MemoryAccessException {
		List<Patch> out = new ArrayList<>();
		byte[] hdr = headerIntact() ? m.bytes(mod.pcHeader, mod.hdrSize)
				: mod.expectedHeader(minor);
		out.add(new Patch(mod.pcHeader, hdr, "pcHeader (" + mod.pcHeaderSource + ")"));
		out.add(new Patch(mod.addr, m.wordBytes(mod.pcHeader), "moduledata.pcHeader"));
		Patch bi = buildinfoPatch();
		if (bi != null) {
			out.add(bi);
		}
		out.addAll(entryOffPatches());
		return out;
	}

	// ------------------------------------------------------------------- encrypted entryOff

	/** Patch label for a restored _func.entryOff (grouped in reports and bookmarks). */
	public static final String ENTRYOFF = "_func.entryOff";

	/** Functions whose _func.entryOff disagreed with ftab (set by {@link #entryOffPatches()}). */
	public int entryOffBad;
	/** garble-style key, when every bad entryOff is entry ^ (nameOff * key); else null. */
	public Long entryOffKey;

	/**
	 * Every _func record repeats its ftab entry offset, and only ftab is needed to run (the
	 * runtime's PC lookup uses it). garble encrypts the _func copy as entryOff ^ (nameOff * key)
	 * and patches funcInfo.entry() to decrypt it, which breaks every tool that reads _func.
	 * Restore the plain value from ftab, and work out the key when the data fits that scheme.
	 */
	List<Patch> entryOffPatches() throws MemoryAccessException {
		List<Patch> out = new ArrayList<>();
		entryOffBad = 0;
		entryOffKey = null;
		if (mod.layout.isGo116()) {
			return out; // 1.16-17 _func holds an absolute entry pointer, not an offset
		}
		java.nio.ByteBuffer ft = java.nio.ByteBuffer.wrap(m.bytes(mod.ftab.ptr(), mod.nfunc * 8))
				.order(java.nio.ByteOrder.LITTLE_ENDIAN);
		List<int[]> bad = new ArrayList<>(); // {plain, encrypted, nameOff}
		for (int i = 0; i < mod.nfunc; i++) {
			int plain = ft.getInt(i * 8);
			long fn = mod.pclntable.ptr() + (ft.getInt(i * 8 + 4) & 0xFFFFFFFFL);
			int enc = m.i32(fn);
			if (enc == plain) {
				continue;
			}
			bad.add(new int[] { plain, enc, m.i32(fn + 4) });
			byte[] b = { (byte) plain, (byte) (plain >> 8), (byte) (plain >> 16), (byte) (plain >> 24) };
			out.add(new Patch(fn, b, ENTRYOFF));
		}
		entryOffBad = bad.size();
		for (int[] f : bad) {
			if ((f[2] & 1) != 0) { // odd nameOff: invertible mod 2^32
				int key = (f[0] ^ f[1]) * inverse(f[2]);
				boolean all = true;
				for (int[] g : bad) {
					all &= (g[0] ^ g[2] * key) == g[1];
				}
				if (all) {
					entryOffKey = key & 0xFFFFFFFFL;
				}
				break;
			}
		}
		return out;
	}

	/** Multiplicative inverse of an odd number mod 2^32 (Newton's iteration). */
	private static int inverse(int n) {
		int x = n;
		for (int i = 0; i < 5; i++) {
			x *= 2 - n * x;
		}
		return x;
	}

	/** One report line per repair, with the per-function entryOff patches folded into one. */
	public List<String> describe(List<Patch> patches, String verb) {
		List<String> out = new ArrayList<>();
		int n = 0;
		for (Patch p : patches) {
			if (p.what().equals(ENTRYOFF)) {
				n++;
			}
			else {
				out.add(verb + " " + p.what() + " @ " + Long.toHexString(p.va()));
			}
		}
		if (n > 0) {
			out.add(verb + " _func.entryOff of " + n + " functions from ftab (" +
				(entryOffKey != null
						? String.format("garble-style encryption, key 0x%08x", entryOffKey)
						: "values did not match a single garble key") +
				")");
		}
		return out;
	}

	/** The subset of {@link #desired()} that differs from current program memory. */
	public List<Patch> needed() throws MemoryAccessException {
		List<Patch> out = new ArrayList<>();
		for (Patch p : desired()) {
			if (!Arrays.equals(m.bytes(p.va(), p.bytes().length), p.bytes())) {
				out.add(p);
			}
		}
		return out;
	}

	/** Writes patches into program memory (caller holds a transaction). */
	public void apply(List<Patch> patches) throws MemoryAccessException {
		for (Patch p : patches) {
			Address a = m.addr(p.va());
			m.mem.setBytes(a, p.bytes());
		}
	}

	public String summary() {
		return String.format(
			"Go %s (%s); moduledata @ %x (layout %s); pcHeader @ %x (%s); %d functions",
			version, versionIsGuess() ? "guess: oldest version of the layout" : versionSource,
			mod.addr, mod.layout.label, mod.pcHeader, mod.pcHeaderSource, mod.nfunc);
	}

	/** Report line when the names are scrambled, else null. */
	public String scrambledNote() {
		if (!namesScrambled) {
			return null;
		}
		return "function names are scrambled (go-strip style), so they were not applied: name " +
			"the functions with Function ID (a Go FID database) instead" +
			(versionIsGuess() ? "; the Go version is unknown, so buildinfo was left alone" : "");
	}
}
