"""Round trip for every tamper profile: tamper -> recover -> compare with the untouched binary.
usage: python test/profile_test.py [binary ...]   (default: test/bins/hello_*)"""
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import gotamper as g  # noqa: E402

TMP = os.path.join(os.path.dirname(__file__), "work", "p.bin")


def p_keeps_modinfo(profile):
    """Profiles that leave the module info string in buildinfo alone."""
    return profile not in ("hard", "decoy")


def check(path, profile):
    orig = open(path, "rb").read()
    img0 = g.Image(orig)
    m0 = g.analyze(img0)[0]
    f0 = list(g.functions(img0, m0))
    os.makedirs(os.path.dirname(TMP), exist_ok=True)
    g.cmd_tamper(path, TMP, profile=profile)
    img = g.Image(open(TMP, "rb").read())
    m = g.analyze(img)[0]
    errs = []
    if m.addr != m0.addr:
        errs.append("moduledata %#x != %#x" % (m.addr, m0.addr))
    strip = profile == "strip"  # names replaced: same addresses, version unknowable
    f = list(g.functions(img, m))
    if [a for a, _ in f] != [a for a, _ in f0] if strip else f != f0:
        errs.append("function list differs")
    if strip and not m.scrambled:
        errs.append("scrambled names not detected")
    if not strip and m.scrambled:
        errs.append("names wrongly flagged as scrambled")
    if m.minor != m0.minor and not strip:
        errs.append("version %s (%s) != %s" % (m.version, m.version_src, m0.version))
    bad, key = g.entryoff_check(img, m)
    if profile in ("entryoff", "garble") and m.fam != "1.16":
        if len(bad) < m.nfunc * 0.9 or key is None:
            errs.append("entryOff encryption not detected (%d bad, key %s)" % (len(bad), key))
    elif bad:
        errs.append("%d entryOff mismatches on a profile that does not touch them" % len(bad))
    g.repair(img)
    img2 = g.Image(bytes(img.data))
    m2 = g.analyze(img2)[0]
    if g.entryoff_check(img2, m2)[0] or img2.read(m2.pclntable[0], 4096) != \
            img0.read(m0.pclntable[0], 4096):
        errs.append("entryOff not restored")
    exp = g.expected_header(img2, m2, m2.minor)
    if img2.read(m2.pcheader, len(exp)) != exp or m2.words[0] != m2.pcheader:
        errs.append("header/pointer not repaired")
    if strip and m2.bi and g.read_buildinfo_version(img2, m2.bi):
        errs.append("buildinfo written although the version is unknown")
    if m2.bi and not strip:
        bv = g.read_buildinfo_version(img2, m2.bi)
        if bv is None or not g._fits(bv, m2) or g._uvarint(img2.read(m2.bi + 32, 10))[0] > 48:
            errs.append("buildinfo after repair: %s" % bv)
        elif m0.bi and g.read_buildinfo_version(img0, m0.bi) == bv:
            # same version: the module info string after it must have survived as well
            def modinfo(im, va):
                n, o = g._uvarint(im.read(va + 32, 10))
                k, p = g._uvarint(im.read(va + 32 + o + n, 10))
                return im.read(va + 32 + o + n + p, k)
            if modinfo(img2, m2.bi) != modinfo(img0, m0.bi) and p_keeps_modinfo(profile):
                errs.append("module info lost")
    if m2.pcheader != m0.pcheader:
        # wiped header: rebuilt anywhere in [real start, funcnametab - hdrsize] is fine
        if not (m0.pcheader <= m2.pcheader <= m0.funcnametab[0] - m0.hdrsize):
            errs.append("header at %#x, real %#x" % (m2.pcheader, m0.pcheader))
    return errs


def main():
    bins = sys.argv[1:] or sorted(glob.glob(os.path.join(os.path.dirname(__file__), "bins", "hello_*")))
    fails = n = 0
    for b in bins:
        for p in g.PROFILES:
            n += 1
            e = check(b, p)
            if e:
                fails += 1
            print("%-4s %-7s %s  %s" % ("FAIL" if e else "ok", p, os.path.basename(b), "; ".join(e)))
    print("\n%d/%d passed" % (n - fails, n))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
