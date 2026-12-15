#!/usr/bin/env python3
"""
gotamper.py - find, dump, tamper (for testing) and repair Go runtime metadata
(pclntab / pcHeader / moduledata / buildinfo) in PE and ELF Go binaries, without
trusting any magic value.  Reference implementation for the GoTamperRecovery
Ghidra extension; also usable on its own.

  gotamper.py scan    <bin>              show the recovered moduledata + header diff
  gotamper.py funcs   <bin> [out.txt]    dump "addr<TAB>name" for every pclntab function
  gotamper.py repair  <bin> <out>        write a copy with pcHeader/moduledata/buildinfo fixed
  gotamper.py tamper  <bin> <out> [--hard | --profile P]   simulate a protector (test generator)
      P = zero (default) | hard | random | magic | ptr | header | poison | decoy |
          entryoff | garble (random magic + encrypted _func.entryOff)

Supports Go 1.16 .. 1.27, 32/64-bit, little endian.
"""
import hashlib
import random
import re
import struct
import sys

MAGIC = {"1.16": 0xFFFFFFFA, "1.18": 0xFFFFFFF0, "1.20": 0xFFFFFFF1}

# Word index (in pointer-sized words) of the moduledata fields after enoptrbss (word 31) that
# differ between layout families.  Words 0..31 are the same in every family >= 1.16.
FAMILIES = [
    # name, minor range, fields
    ("1.27", (27, 99), dict(types=37, typedesclen=38, etypes=39, itaboffset=40, itabsize=41,
                            rodata=42, gofunc=43, epclntab=44, textsectmap=45)),
    ("1.26", (26, 26), dict(covctrs=32, end=34, types=37, etypes=38, rodata=39, gofunc=40,
                            epclntab=41, textsectmap=42, typelinks=45, itablinks=48)),
    ("1.20", (20, 25), dict(covctrs=32, end=34, types=37, etypes=38, rodata=39, gofunc=40,
                            textsectmap=41, typelinks=44, itablinks=47)),
    ("1.18", (18, 19), dict(end=32, types=35, etypes=36, gofunc=37, textsectmap=38,
                            typelinks=41, itablinks=44)),
    ("1.16", (16, 17), dict(end=32, types=35, etypes=36, textsectmap=37, typelinks=40,
                            itablinks=43)),
]
for _n, _r, _f in FAMILIES:  # 1.27 has 'end' at 34 like 1.20+
    _f.setdefault("end", 34)

# Runtime function names that first appear in a given minor version and are present in every
# binary of that version or later (derived from a corpus of Go release binaries + hello world builds).
# The exported names after them survive garble -tiny, which removes unexported function names.
VERSION_MARKERS = {
    21: ["runtime.wbMove", "runtime.wbZero", "runtime.doInit1"],
    22: ["runtime.rand", "runtime.gdestroy", "runtime.randinit",
        "internal/chacha8rand.(*State).Init", "internal/chacha8rand.(*State).Refill"],
    23: ["runtime.itabInit", "runtime.popDefer", "runtime.getcallerfp",
        "internal/runtime/atomic.(*Uint64).Store", "internal/runtime/atomic.(*Int32).Store", "internal/runtime/exithook.Run"],
    24: ["runtime.buildGCMask", "runtime.unlock2Wake", "runtime.mallocgcLarge",
        "internal/runtime/maps.NewMap", "internal/runtime/maps.(*Iter).Init", "internal/runtime/maps.(*Iter).Next"],
    25: ["runtime.getCPUCount", "runtime.runCheckmark", "runtime.runFinalizers",
        "internal/runtime/maps.(*unhashableTypeError).Error", "internal/runtime/maps.unhashableTypeError.Error"],
    26: ["runtime.scanSpan", "runtime.gcEndWork", "runtime.scanObject",
        "internal/strconv.AppendInt", "internal/strconv.FormatInt", "internal/abi.BoundsDecode"],
    27: ["runtime.mutexevent", "runtime.mallocPanic", "runtime.addModuleItabs"],
}

BUILDINFO_MAGIC = b"\xff Go buildinf:"
BUILDID_MAGIC = b"\xff Go build ID: \""


class Image:
    """Minimal PE / ELF virtual memory view backed by the file bytes."""

    def __init__(self, data):
        self.data = bytearray(data)
        self.sections = []  # (name, va, vsize, fileoff, rawsize, exec, write)
        if data[:2] == b"MZ":
            self._pe()
        elif data[:4] == b"\x7fELF":
            self._elf()
        else:
            raise ValueError("not PE or ELF")

    def _pe(self):
        d = self.data
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        self.machine, nsec, _, _, _, optsz = struct.unpack_from("<HHIIIH", d, pe + 4)
        opt = pe + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        self.ptr = 8 if magic == 0x20B else 4
        self.base = struct.unpack_from("<Q" if self.ptr == 8 else "<I", d,
                                       opt + (24 if self.ptr == 8 else 28))[0]
        self.arch = {0x14C: "386", 0x8664: "amd64", 0x1C0: "arm", 0x1C4: "arm",
                     0xAA64: "arm64"}.get(self.machine, "?")
        sh = opt + optsz
        for i in range(nsec):
            o = sh + 40 * i
            name = d[o:o + 8].rstrip(b"\0").decode("latin1")
            vsize, va, rawsz, rawoff = struct.unpack_from("<IIII", d, o + 8)
            ch = struct.unpack_from("<I", d, o + 36)[0]
            self.sections.append((name, self.base + va, max(vsize, rawsz), rawoff,
                                  min(rawsz, vsize) if vsize else rawsz,
                                  bool(ch & 0x20000000), bool(ch & 0x80000000)))
        self.format = "pe"

    def _elf(self):
        d = self.data
        cls = d[4]
        if d[5] != 1:
            raise ValueError("big endian ELF not supported")
        self.ptr = 8 if cls == 2 else 4
        if cls == 2:
            mach = struct.unpack_from("<H", d, 18)[0]
            shoff = struct.unpack_from("<Q", d, 40)[0]
            shentsz, shnum, shstrndx = struct.unpack_from("<HHH", d, 58)
        else:
            mach = struct.unpack_from("<H", d, 18)[0]
            shoff = struct.unpack_from("<I", d, 32)[0]
            shentsz, shnum, shstrndx = struct.unpack_from("<HHH", d, 46)
        self.machine = mach
        self.arch = {3: "386", 62: "amd64", 40: "arm", 183: "arm64", 243: "riscv64"}.get(mach, "?")
        secs = []
        for i in range(shnum):
            o = shoff + i * shentsz
            if cls == 2:
                nm, typ, flags, addr, off, size = struct.unpack_from("<IIQQQQ", d, o)
            else:
                nm, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", d, o)
            secs.append((nm, typ, flags, addr, off, size))
        stroff = secs[shstrndx][4] if shstrndx < len(secs) else 0
        self.name_off = {}
        for nm, typ, flags, addr, off, size in secs:
            if not addr or not (flags & 2):  # SHF_ALLOC
                continue
            end = d.find(b"\0", stroff + nm)
            name = d[stroff + nm:end].decode("latin1")
            nobits = typ == 8
            self.name_off[addr] = stroff + nm
            self.sections.append((name, addr, size, off, 0 if nobits else size,
                                  bool(flags & 4), bool(flags & 1)))
        self.base = 0
        self.format = "elf"

    # -- memory access --------------------------------------------------------------------
    def sec_of(self, va):
        for s in self.sections:
            if s[1] <= va < s[1] + s[2]:
                return s
        return None

    def mapped(self, va):
        return self.sec_of(va) is not None

    def off(self, va):
        s = self.sec_of(va)
        if s is None or va - s[1] >= s[4]:
            return None
        return s[3] + (va - s[1])

    def read(self, va, n):
        o = self.off(va)
        if o is None:
            raise KeyError(hex(va))
        return bytes(self.data[o:o + n])

    def word(self, va):
        return struct.unpack("<Q" if self.ptr == 8 else "<I", self.read(va, self.ptr))[0]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def i32(self, va):
        return struct.unpack("<i", self.read(va, 4))[0]

    def cstr(self, va, maxlen=4096):
        b = self.read(va, 1)
        o = self.off(va)
        end = self.data.find(b"\0", o, o + maxlen)
        b = bytes(self.data[o:end if end >= 0 else o + maxlen])
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            return b.decode("latin1")

    def write(self, va, b):
        o = self.off(va)
        if o is None:
            raise KeyError(hex(va))
        self.data[o:o + len(b)] = b

    def is_exec(self, va):
        s = self.sec_of(va)
        return s is not None and s[5]


class Module:
    pass


def _slice(w, i):
    return w[i], w[i + 1], w[i + 2]


def _check_head(img, w):
    """Family independent invariants of moduledata words 0..31 (pcHeader word ignored)."""
    sl = [_slice(w, i) for i in (1, 4, 7, 10, 13, 16)]
    for p, n, c in sl:
        if n == 0 or n > c or not img.mapped(p):
            return False
    ftn, cut, fil, pct, pcl, ftab = sl
    if not (ftn[0] < cut[0] < fil[0] < pct[0] < pcl[0]):
        return False
    if ftab[0] != pcl[0]:
        return False
    minpc, maxpc, text, etext = w[20], w[21], w[22], w[23]
    if not (text <= minpc < maxpc <= etext) or not img.mapped(text):
        return False
    # contiguous pclntab: each table ends where the next one starts (cutab holds uint32s)
    # (Go <= 1.25 stores cutab's length in bytes, 1.26+ in elements: accept either)
    if ftn[0] + ftn[1] > cut[0] or cut[0] + cut[1] > fil[0] or fil[0] + fil[1] > pct[0]:
        return False
    if not (w[24] <= w[25] and w[26] <= w[27] and w[28] <= w[29] and w[30] <= w[31]):
        return False
    return True


def _check_family(img, w, fam, text):
    f = fam[2]
    try:
        types, etypes = w[f["types"]], w[f["etypes"]]
        if not (types < etypes and img.mapped(types)):
            return False
        if w[f["end"]] < w[31]:
            return False
        if "covctrs" in f and w[f["covctrs"]] > w[f["covctrs"] + 1]:
            return False
        if "typedesclen" in f and not (0 < w[f["typedesclen"]] <= etypes - types):
            return False
        if "gofunc" in f and not img.mapped(w[f["gofunc"]]):
            return False
        p, n, c = _slice(w, f["textsectmap"])
        if not (1 <= n <= 64 and n == c and img.mapped(p)):
            return False
        sz = img.ptr
        # textsect{vaddr, end, baseaddr}: first section starts at offset 0 of runtime.text
        if img.word(p) != 0 or img.word(p + 2 * sz) != text:
            return False
        if "typelinks" in f:
            p, n, c = _slice(w, f["typelinks"])
            if n > c or (n and not img.mapped(p)):
                return False
            p, n, c = _slice(w, f["itablinks"])
            if n > c or (n and not img.mapped(p)):
                return False
    except KeyError:
        return False
    return True


def find_modules(img):
    """Scan every initialized, non-executable section for moduledata-shaped records."""
    sz = img.ptr
    fmt = "<Q" if sz == 8 else "<I"
    nwords = 52
    out = []
    for name, va, vsize, off, raw, ex, wr in img.sections:
        if ex or raw < nwords * sz:
            continue
        blob = bytes(img.data[off:off + raw])
        words = struct.unpack("<%d%s" % (len(blob) // sz, fmt[1]), blob[:len(blob) // sz * sz])
        for i in range(0, len(words) - nwords):
            # quick reject: funcnametab len <= cap and cutab len <= cap
            if words[i + 2] == 0 or words[i + 2] > words[i + 3] or words[i + 5] > words[i + 6]:
                continue
            if words[i + 16] != words[i + 13]:
                continue
            w = words[i:i + nwords]
            if not _check_head(img, w):
                continue
            for fam in FAMILIES:
                if _check_family(img, w, fam, w[22]):
                    m = Module()
                    m.addr = va + i * sz
                    m.words = list(w)
                    m.family = fam
                    _decode(img, m)
                    out.append(m)
                    break
    return out


def _decode(img, m):
    w, f = m.words, m.family[2]
    m.fam = m.family[0]
    m.funcnametab, m.cutab, m.filetab, m.pctab, m.pclntable, m.ftab = (
        _slice(w, i) for i in (1, 4, 7, 10, 13, 16))
    m.minpc, m.maxpc, m.text, m.etext = w[20:24]
    m.types, m.etypes = w[f["types"]], w[f["etypes"]]
    m.textsectmap = _slice(w, f["textsectmap"])
    m.typelinks = _slice(w, f["typelinks"]) if "typelinks" in f else None
    m.itablinks = _slice(w, f["itablinks"]) if "itablinks" in f else None
    m.nfunc = m.ftab[1] - 1
    sz = img.ptr
    m.hdrsize = 8 + (7 if m.fam == "1.16" else 8) * sz
    m.pcheader = locate_pcheader(img, m)
    sects = []
    p, n, _ = m.textsectmap
    for i in range(n):
        sects.append((img.word(p + 3 * sz * i), img.word(p + 3 * sz * i + sz),
                      img.word(p + 3 * sz * i + 2 * sz)))
    m.sects = sects


def locate_pcheader(img, m):
    """The header sits before funcnametab, followed by 0..N bytes of alignment padding."""
    sz = img.ptr
    ftn = m.funcnametab[0]
    hi = ftn - m.hdrsize
    lo = hi - 256
    if lo <= m.words[0] <= hi:
        return m.words[0]
    fno = 8 + (2 if m.fam == "1.16" else 3) * sz  # funcnameOffset field
    for h in range(hi - hi % 4, lo, -4):
        try:  # funcnameOffset, cuOffset and filetabOffset must all point back correctly
            if (img.word(h + fno) == ftn - h and img.word(h + fno + sz) == m.cutab[0] - h
                    and img.word(h + fno + 2 * sz) == m.filetab[0] - h):
                return h
        except KeyError:
            break
    return hi  # header fully wiped: any spot in [real start, hi] only covers header + padding


def count_files(img, m):
    """pcHeader.nfiles = number of distinct file offsets referenced from cutab."""
    p, n, _ = m.cutab
    nbytes = n if p + 4 * n > m.filetab[0] else 4 * n
    vals = struct.unpack("<%dI" % (nbytes // 4), img.read(p, nbytes - nbytes % 4))
    return len(set(vals) - {0xFFFFFFFF})


def text_addr(m, off):
    if len(m.sects) > 1:
        for vaddr, end, base in m.sects:
            if vaddr <= off < end:
                return base + off - vaddr
    return m.text + off


def functions(img, m):
    """Yield (entry address, name) for every function in ftab."""
    sz = img.ptr
    ft = m.ftab[0]
    pcl = m.pclntable[0]
    ftn = m.funcnametab[0]
    for i in range(m.nfunc):
        if m.fam == "1.16":
            entry = img.word(ft + 2 * sz * i)
            funcoff = img.word(ft + 2 * sz * i + sz)
            nameoff = img.i32(pcl + funcoff + sz)
        else:
            entry = text_addr(m, img.u32(ft + 8 * i))
            funcoff = img.u32(ft + 8 * i + 4)
            nameoff = img.i32(pcl + funcoff + 4)
        name = img.cstr(ftn + nameoff) if 0 <= nameoff < m.funcnametab[1] else ""
        yield entry, name


def min_lc(img):
    return {"amd64": 1, "386": 1, "arm": 4, "arm64": 4, "riscv64": 2}.get(img.arch, 1)


def expected_header(img, m, minor):
    sz = img.ptr
    W = "<Q" if sz == 8 else "<I"
    fam = "1.16" if m.fam == "1.16" else ("1.18" if m.fam == "1.18" else "1.20")
    b = struct.pack("<IBBBB", MAGIC[fam], 0, 0, min_lc(img), sz)
    b += struct.pack(W, m.nfunc) + struct.pack(W, count_files(img, m))
    if m.fam != "1.16":
        b += struct.pack(W, 0 if minor >= 26 else m.text)
    for t in (m.funcnametab, m.cutab, m.filetab, m.pctab, m.pclntable):
        b += struct.pack(W, t[0] - m.pcheader)
    return b


def version_from_strings(img, m):
    """go1.N[.M] strings in non-exec memory whose minor fits the layout family."""
    lo, hi = m.family[1]
    best = {}
    for name, va, vsize, off, raw, ex, wr in img.sections:
        if ex:
            continue
        for mt in re.finditer(rb"go1\.(\d{1,2})(?:\.(\d{1,2}))?(?![0-9A-Za-z.])",
                              img.data[off:off + raw]):
            minor = int(mt.group(1))
            if lo <= minor <= hi:
                s = mt.group(0).decode()
                best[s] = best.get(s, 0) + 1
    if not best:
        return None
    # prefer the most specific (with patch level), then most frequent
    return max(best, key=lambda s: (s.count("."), best[s]))


def version_from_markers(names, m):
    lo, hi = m.family[1]
    minor = lo
    for v in sorted(VERSION_MARKERS):
        if lo <= v <= hi and sum(n in names for n in VERSION_MARKERS[v]) >= 2:
            minor = v
    return minor


GO_SECTION_NAMES = (".go.buildinfo", "__go_buildinfo", ".data")


def buildinfo_loc(img, m):
    for want in GO_SECTION_NAMES:
        for s in img.sections:
            if s[0] == want and (want != ".data" or img.format == "pe"):
                return s[1]
    # renamed ELF section: a small data section that starts with a (wiped) buildinfo header
    for name, va, vsize, off, raw, ex, wr in img.sections:
        if ex or not (32 <= raw <= 1 << 20):
            continue
        if any(va <= x < va + vsize for x in (m.addr, m.funcnametab[0], m.pcheader, m.types)):
            continue
        h = bytes(img.data[off:off + 48])
        if (h[:14] in (BUILDINFO_MAGIC, bytes(14)) and h[14] in (0, img.ptr) and h[15] in (0, 2)
                and not any(h[16:32]) and (h[32:36] == bytes(4) or h[33:37] == b"go1.")):
            return va
    return None


def read_buildinfo_version(img, va):
    try:
        hdr = img.read(va, 32)
        if hdr[:14] != BUILDINFO_MAGIC or not (hdr[15] & 2):
            return None
        n, o = _uvarint(img.read(va + 32, 10))
        return img.read(va + 32 + o, n).decode("latin1")
    except KeyError:
        return None


def _uvarint(b):
    x = s = 0
    for i, c in enumerate(b):
        x |= (c & 0x7F) << s
        if c < 0x80:
            return x, i + 1
        s += 7
    return x, len(b)


def _varint_bytes(x):
    out = bytearray()
    while True:
        c = x & 0x7F
        x >>= 7
        out.append(c | (0x80 if x else 0))
        if not x:
            return bytes(out)


def _fits(v, m):
    mt = re.match(r"go1\.(\d+)", v)
    lo, hi = m.family[1]
    return bool(mt) and lo <= int(mt.group(1)) <= hi


def _rewrite_version(img, m):
    """Replace a decoy buildinfo version, keeping the module info string that follows it."""
    ovl, oo = _uvarint(img.read(m.bi + 32, 10))
    after = 32 + oo + ovl
    mil, mo = _uvarint(img.read(m.bi + after, 10))
    if mil > 1 << 20:
        return False
    modinfo = img.read(m.bi + after, mo + mil)
    v = m.version.encode()
    rec = BUILDINFO_MAGIC + bytes([img.ptr, 2]) + bytes(16) + _varint_bytes(len(v)) + v + modinfo
    old_len = after + len(modinfo)
    if len(rec) > old_len and any(img.read(m.bi + old_len, len(rec) - old_len)):
        return False
    img.write(m.bi, rec + bytes(max(0, old_len - len(rec))))
    return True


def _func_entries(img, m):
    """(address of _func, ftab entry offset, _func.entryOff, _func.nameOff) per function."""
    ft, pcl = m.ftab[0], m.pclntable[0]
    raw = img.read(ft, 8 * m.nfunc)
    for i in range(m.nfunc):
        plain, funcoff = struct.unpack_from("<II", raw, 8 * i)
        fn = pcl + funcoff
        yield fn, plain, img.u32(fn), img.u32(fn + 4)


def entryoff_check(img, m):
    """_func.entryOff values that disagree with ftab, and the garble key if one explains them all.
    garble stores entryOff ^ (nameOff * key) and patches funcInfo.entry() to undo it."""
    if m.fam == "1.16":
        return [], None
    bad = [(fn, plain, enc, n) for fn, plain, enc, n in _func_entries(img, m) if enc != plain]
    key = None
    for fn, plain, enc, n in bad:
        if n & 1:  # odd nameOff is invertible mod 2^32
            k = ((plain ^ enc) * pow(n, -1, 1 << 32)) & 0xFFFFFFFF
            if all((p ^ (nn * k & 0xFFFFFFFF)) == e for _, p, e, nn in bad):
                key = k
            break
    return bad, key


def names_scrambled(names):
    """True when most function names do not look like Go names (pkg.Func): a go-strip style
    tool replaced them. garble's names keep the dot, so they don't count."""
    named = [n for n in names if n]
    return len(named) >= 50 and 2 * sum("." in n for n in named) < len(named)


def analyze(img):
    mods = find_modules(img)
    if not mods:
        raise SystemExit("no moduledata found")
    m = mods[0]
    names = {n for _, n in functions(img, m)}
    bi = buildinfo_loc(img, m)
    biv = read_buildinfo_version(img, bi) if bi else None
    m.bi_bogus = biv is not None and not _fits(biv, m)  # planted version the layout rules out
    ver = (None if m.bi_bogus else biv) or version_from_strings(img, m)
    src = "buildinfo/strings"
    m.scrambled = names_scrambled(names)
    if ver is None:
        ver = "go1.%d" % version_from_markers(names, m)
        src = "function markers"
        if m.scrambled:
            src = "guess: names scrambled, oldest version of the layout"
    m.version, m.version_src = ver, src
    m.minor = int(ver.split(".")[1])
    m.bi = bi
    return mods


def cmd_scan(path):
    img = Image(open(path, "rb").read())
    mods = analyze(img)
    for m in mods:
        print("moduledata @ %#x  layout %s  ptr=%d arch=%s" % (m.addr, m.fam, img.ptr, img.arch))
        print("  version %s (from %s)" % (m.version, m.version_src))
        print("  text %#x-%#x  nfunc %d  types %#x-%#x  textsects %d" % (
            m.text, m.etext, m.nfunc, m.types, m.etypes, len(m.sects)))
        print("  pcHeader expected %#x, moduledata[0]=%#x %s" % (
            m.pcheader, m.words[0], "OK" if m.words[0] == m.pcheader else "TAMPERED"))
        exp = expected_header(img, m, m.minor)
        cur = img.read(m.pcheader, len(exp))
        print("  header %s" % ("OK" if cur == exp else "TAMPERED"))
        if cur != exp:
            print("    have", cur.hex())
            print("    want", exp.hex())
        bad, key = entryoff_check(img, m)
        if bad:
            print("  _func.entryOff ENCRYPTED in %d/%d functions (%s)" % (
                len(bad), m.nfunc, "garble key %#010x" % key if key is not None else "no single key"))
        if m.scrambled:
            print("  function names SCRAMBLED (go-strip style): not usable; name the functions with"
                  " Function ID instead")
        bv = read_buildinfo_version(img, m.bi) if m.bi else None
        print("  buildinfo @ %s: %s%s" % (hex(m.bi) if m.bi else None, bv or "MISSING/TAMPERED",
                                          "  (rejected: not a version this layout allows)" if m.bi_bogus else ""))


def cmd_funcs(path, out=None):
    img = Image(open(path, "rb").read())
    m = analyze(img)[0]
    lines = ["%x\t%s" % (a, n) for a, n in functions(img, m)]
    if out:
        open(out, "w").write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def repair(img):
    """Fix pcHeader, moduledata.pcHeader and buildinfo in place.  Returns a change log."""
    log = []
    for m in analyze(img):
        sz = img.ptr
        exp = expected_header(img, m, m.minor)
        if img.read(m.pcheader, len(exp)) != exp:
            img.write(m.pcheader, exp)
            log.append("pcHeader @ %#x rewritten" % m.pcheader)
        if m.words[0] != m.pcheader:
            img.write(m.addr, struct.pack("<Q" if sz == 8 else "<I", m.pcheader))
            log.append("moduledata.pcHeader @ %#x -> %#x" % (m.addr, m.pcheader))
        if m.bi and m.scrambled and m.version_src.startswith("guess"):
            # the version would only be a guess, and a valid buildinfo makes Ghidra's Golang
            # analyzer apply the scrambled names over whatever Function ID found
            log.append("buildinfo @ %#x left alone: function names are scrambled and the Go "
                       "version is unknown" % m.bi)
        elif m.bi and m.bi_bogus:
            bad = read_buildinfo_version(img, m.bi)
            if _rewrite_version(img, m):
                log.append("buildinfo version %s contradicts the layout, replaced with %s" % (
                    bad, m.version))
            else:
                log.append("buildinfo version %s contradicts the layout (left alone)" % bad)
        elif m.bi and read_buildinfo_version(img, m.bi) is None:
            hdr = img.read(m.bi, 32)
            n, o = _uvarint(img.read(m.bi + 32, 10))
            try:
                old = img.read(m.bi + 32 + o, n) if 0 < n < 40 else b""
            except KeyError:
                old = b""
            if re.fullmatch(rb"go1\.\d+.*", old):
                img.write(m.bi, BUILDINFO_MAGIC + bytes([sz, 2]))
                log.append("buildinfo magic restored @ %#x (%s)" % (m.bi, old.decode()))
            else:
                v = m.version.encode()
                blob = BUILDINFO_MAGIC + bytes([sz, 2]) + bytes(16)
                blob += _varint_bytes(len(v)) + v + _varint_bytes(0)
                # never overwrite what does not look like a wiped buildinfo record
                cur = img.read(m.bi, len(blob))
                if cur[14] in (0, sz) and not any(cur[16:]):
                    img.write(m.bi, blob)
                    log.append("buildinfo synthesized @ %#x (%s)" % (m.bi, m.version))
                else:
                    log.append("buildinfo @ %#x not recognizable, left alone" % m.bi)
        bad, key = entryoff_check(img, m)
        for fn, plain, enc, n in bad:
            img.write(fn, struct.pack("<I", plain))
        if bad:
            log.append("_func.entryOff restored from ftab in %d functions (%s)" % (
                len(bad), "garble key %#010x" % key if key is not None else "no single key"))
        if img.format == "elf":
            for va, want in ((m.bi, ".go.buildinfo"), (m.pcheader, ".gopclntab")):
                sec = img.sec_of(va) if va else None
                if sec and sec[1] == va and sec[0] != want and len(sec[0]) == len(want) and                         va in img.name_off:
                    o = img.name_off[va]
                    img.data[o:o + len(want)] = want.encode()
                    log.append("section %s renamed back to %s" % (sec[0], want))
        break  # first module only
    return log


def cmd_repair(path, out):
    img = Image(open(path, "rb").read())
    for l in repair(img) or ["nothing to repair"]:
        print(l)
    open(out, "wb").write(img.data)


PROFILES = ("zero", "hard", "random", "magic", "ptr", "header", "poison", "decoy", "entryoff",
            "garble", "strip")
# decoy version per layout family: a plausible release from a *different* family
DECOY = {"1.16": "go1.21.13", "1.18": "go1.22.12", "1.20": "go1.18.10", "1.26": "go1.22.12",
         "1.27": "go1.24.13"}
NAME_CHARS = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _scramble_strings(img, start, length, rnd):
    """Replace every byte of each NUL-terminated string in [start, start+length) with a random
    letter or digit, keeping the lengths, so every offset into the table stays valid."""
    b = bytearray(img.read(start, length))
    for i, c in enumerate(b):
        if c:
            b[i] = NAME_CHARS[rnd.randrange(len(NAME_CHARS))]
    img.write(start, bytes(b))


def cmd_tamper(path, out, hard=False, profile=None):
    """Simulate a protector: wipe what Go loaders/analyzers key on, keep the runtime tables.
    profile: zero (default) | hard | random | magic | ptr | header | poison | decoy |
             entryoff | garble | strip"""
    profile = profile or ("hard" if hard else "zero")
    if profile not in PROFILES:
        raise SystemExit("unknown profile " + profile)
    img = Image(open(path, "rb").read())
    m = analyze(img)[0]
    sz = img.ptr
    W = "<Q" if sz == 8 else "<I"
    rnd = random.Random(hashlib.sha256(bytes(img.data[:4096]) + profile.encode()).digest())
    if profile == "random":
        img.write(m.pcheader, rnd.randbytes(m.hdrsize))
        img.write(m.addr, rnd.randbytes(sz))
        if m.bi:
            img.write(m.bi, rnd.randbytes(16))
        o = img.data.find(BUILDID_MAGIC)
        if o >= 0:
            img.data[o:o + len(BUILDID_MAGIC)] = rnd.randbytes(len(BUILDID_MAGIC))
        open(out, "wb").write(img.data)
        return
    if profile in ("magic", "garble"):  # garble-style: custom magic, rest of the header untouched
        img.write(m.pcheader, struct.pack("<I", rnd.getrandbits(32) | 0x80000000))
    if profile in ("entryoff", "garble"):  # garble: _func.entryOff ^= nameOff * key
        if m.fam == "1.16":
            raise SystemExit("entryOff encryption needs Go 1.18+")
        key = rnd.getrandbits(32)
        for fn, plain, enc, name_off in _func_entries(img, m):
            img.write(fn, struct.pack("<I", plain ^ (name_off * key & 0xFFFFFFFF)))
    if profile in ("magic", "entryoff", "garble"):
        open(out, "wb").write(img.data)
        return
    if profile == "ptr":
        img.write(m.addr, bytes(sz))
        open(out, "wb").write(img.data)
        return
    if profile == "header":
        img.write(m.pcheader, bytes(m.hdrsize))
        open(out, "wb").write(img.data)
        return
    if profile == "poison":  # magic stays valid, the counts and table offsets lie
        cnt = 8 + 2 * sz  # magic/pads/minLC/ptrSize + nfunc + nfiles
        img.write(m.pcheader + 8, struct.pack(W, rnd.randrange(1, m.nfunc)))
        img.write(m.pcheader + 8 + sz, struct.pack(W, rnd.randrange(1, 5000)))
        first = cnt + (0 if m.fam == "1.16" else sz)  # skip textStart
        for i in range(5):
            img.write(m.pcheader + first + i * sz, struct.pack(W, rnd.randrange(0x40, 1 << 20) & ~7))
        open(out, "wb").write(img.data)
        return
    if profile == "strip":  # go-strip style: tables intact, every name and version replaced
        _scramble_strings(img, m.funcnametab[0], m.funcnametab[1], rnd)
        _scramble_strings(img, m.filetab[0], m.filetab[1], rnd)
        if m.bi and img.read(m.bi + 15, 1)[0] & 2:  # inline version and modinfo -> empty
            n, o = _uvarint(img.read(m.bi + 32, 10))
            n2, o2 = _uvarint(img.read(m.bi + 32 + o + n, 10))
            img.write(m.bi + 32, bytes(o + n + o2 + n2))
        o = img.data.find(BUILDID_MAGIC)
        if o >= 0:
            e = img.data.find(b'"', o + len(BUILDID_MAGIC))
            for i in range(o + len(BUILDID_MAGIC), e if e > 0 else o):
                img.data[i] = NAME_CHARS[rnd.randrange(len(NAME_CHARS))]
        for mt in list(re.finditer(rb"go1\.\d{1,2}(?:\.\d{1,2})?", img.data)):
            img.data[mt.start():mt.end()] = b"\0" * (mt.end() - mt.start())
        open(out, "wb").write(img.data)
        return
    hard = profile in ("hard", "decoy")
    # pcHeader: magic, pads, minLC, ptrSize, nfunc, nfiles, textStart, offsets
    img.write(m.pcheader, bytes(m.hdrsize))
    # moduledata.pcHeader pointer
    img.write(m.addr, bytes(sz))
    # pcHeader: magic, pads, minLC, ptrSize, nfunc, nfiles, textStart, offsets
    img.write(m.pcheader, bytes(m.hdrsize))
    # moduledata.pcHeader pointer
    img.write(m.addr, bytes(sz))
    # buildinfo header (+ inline version string when --hard)
    if m.bi:
        img.write(m.bi, bytes(16))
        if hard:
            n, o = _uvarint(img.read(m.bi + 32, 10))
            img.write(m.bi + 32, bytes(o + n))
    # Go build ID at start of text
    o = img.data.find(BUILDID_MAGIC)
    if o >= 0:
        img.data[o:o + len(BUILDID_MAGIC)] = bytes(len(BUILDID_MAGIC))
    if hard:  # wipe every go1.N version string
        for mt in list(re.finditer(rb"go1\.\d{1,2}(?:\.\d{1,2})?", img.data)):
            img.data[mt.start():mt.end()] = b"\0" * (mt.end() - mt.start())
    # ELF: rename the Go section names the loader keys on
    if img.format == "elf":
        for nm in (b".gopclntab", b".go.buildinfo", b".note.go.buildid"):
            o = img.data.find(nm + b"\0")
            if o >= 0:
                img.data[o + 1:o + len(nm)] = b"x" * (len(nm) - 1)
    if profile == "decoy" and m.bi:  # valid-looking buildinfo that names the wrong release
        v = DECOY[m.fam].encode()
        img.write(m.bi, BUILDINFO_MAGIC + bytes([sz, 2]) + bytes(16) + _varint_bytes(len(v)) + v
                  + _varint_bytes(0))
    open(out, "wb").write(img.data)


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        raise SystemExit(__doc__)
    c = a[0]
    if c == "scan":
        cmd_scan(a[1])
    elif c == "funcs":
        cmd_funcs(a[1], a[2] if len(a) > 2 else None)
    elif c == "repair":
        cmd_repair(a[1], a[2])
    elif c == "tamper":
        prof = a[a.index("--profile") + 1] if "--profile" in a else None
        cmd_tamper(a[1], a[2], "--hard" in a, prof)
    else:
        raise SystemExit(__doc__)
