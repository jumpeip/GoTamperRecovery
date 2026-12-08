package gotamper;

/**
 * Layout families of runtime.moduledata.  Words 0..31 (pcHeader .. enoptrbss) are identical in
 * every Go release since 1.16; the families differ only in the fields after enoptrbss.  Values
 * are word indexes (pointer-sized words), -1 when the field does not exist.
 */
public enum GoLayout {
	//      name    min max   end types tdlen etypes covctrs gofunc epcln tsmap tlinks itlinks
	V1_27("1.27", 27, 99, 34, 37, 38, 39, 32, 43, 44, 45, -1, -1),
	V1_26("1.26", 26, 26, 34, 37, -1, 38, 32, 40, 41, 42, 45, 48),
	V1_20("1.20", 20, 25, 34, 37, -1, 38, 32, 40, -1, 41, 44, 47),
	V1_18("1.18", 18, 19, 32, 35, -1, 36, -1, 37, -1, 38, 41, 44),
	V1_16("1.16", 16, 17, 32, 35, -1, 36, -1, -1, -1, 37, 40, 43);

	public static final int GO116_MAGIC = 0xFFFFFFFA;
	public static final int GO118_MAGIC = 0xFFFFFFF0;
	public static final int GO120_MAGIC = 0xFFFFFFF1;

	/** Number of moduledata words the scanner reads (covers textsectmap of every family). */
	public static final int SCAN_WORDS = 52;

	public final String label;
	public final int minMinor, maxMinor;
	public final int end, types, typedesclen, etypes, covctrs, gofunc, epclntab;
	public final int textsectmap, typelinks, itablinks;

	GoLayout(String label, int minMinor, int maxMinor, int end, int types, int typedesclen,
			int etypes, int covctrs, int gofunc, int epclntab, int textsectmap, int typelinks,
			int itablinks) {
		this.label = label;
		this.minMinor = minMinor;
		this.maxMinor = maxMinor;
		this.end = end;
		this.types = types;
		this.typedesclen = typedesclen;
		this.etypes = etypes;
		this.covctrs = covctrs;
		this.gofunc = gofunc;
		this.epclntab = epclntab;
		this.textsectmap = textsectmap;
		this.typelinks = typelinks;
		this.itablinks = itablinks;
	}

	public boolean isGo116() {
		return this == V1_16;
	}

	/** pclntab magic the linker writes for this family. */
	public int magic() {
		return switch (this) {
			case V1_16 -> GO116_MAGIC;
			case V1_18 -> GO118_MAGIC;
			default -> GO120_MAGIC;
		};
	}

	/** Size of runtime.pcHeader in bytes. */
	public int headerSize(int ptrSize) {
		return 8 + (isGo116() ? 7 : 8) * ptrSize;
	}

	/** Byte offset of pcHeader.funcnameOffset. */
	public int funcnameOffsetField(int ptrSize) {
		return 8 + (isGo116() ? 2 : 3) * ptrSize;
	}
}
