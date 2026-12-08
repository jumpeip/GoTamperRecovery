"""Round-trip test over the hello builds in test/bins (+ an optional corpus).

For every binary: tamper (normal and --hard), then check that
  * moduledata is found again and the layout family is right
  * the recovered function list equals the one from the untouched binary (and the truth file)
  * the Go version is recovered (exact from strings, or the minor from function markers)
  * repair() restores pcHeader / moduledata[0] byte for byte, and buildinfo parses again
usage: python test/corpus_test.py [--quick]

Optional corpus: set GO_CORPUS to a directory holding samples/samples.json, a list of
{"bin": path, "go": "go1.N.M", "tag_id": id}, and samples/truth/<tag_id>.txt truth files
(header line, then "hexaddr<TAB>name" per function).
"""
import glob
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import gotamper as g  # noqa: E402

CORPUS = os.environ.get("GO_CORPUS", "")


def bins():
    out = [(p, re.search(r"go1\.\d+\.\d+", p).group(0), None)
           for p in sorted(glob.glob(os.path.join(os.path.dirname(__file__), "bins", "hello_*")))]
    if not CORPUS:
        return out
    for s in json.load(open(CORPUS + "/samples/samples.json")):
        out.append((s["bin"], s["go"], CORPUS + "/samples/truth/%s.txt" % s["tag_id"]))
    return out


def truth_names(path):
    names = {}
    for l in open(path, encoding="utf-8").read().splitlines()[1:]:
        a, n = l.split("\t", 1)
        names[int(a, 16)] = n
    return names


def tamper_bytes(data, hard):
    tmp = os.path.join(os.path.dirname(__file__), "work", "t.bin")
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    open(tmp, "wb").write(data)
    g.cmd_tamper(tmp, tmp, hard)
    return open(tmp, "rb").read()


def main():
    quick = "--quick" in sys.argv
    rows = bins()
    if quick:
        rows = rows[:18] + rows[18::6]
    fails = 0
    for path, ver, truth in rows:
        t0 = time.time()
        orig = open(path, "rb").read()
        img0 = g.Image(orig)
        m0 = g.analyze(img0)[0]
        f0 = list(g.functions(img0, m0))
        msg = []
        if truth and os.path.exists(truth):
            tn = truth_names(truth)
            ours = dict(f0)
            multi = {}
            for a, n in f0:
                multi.setdefault(a, set()).add(n)
            agree = sum(1 for a, n in tn.items() if n in multi.get(a, ()))
            if agree < len(tn) - 1:  # truth includes go:buildid pseudo entry
                msg.append("truth %d/%d" % (agree, len(tn)))
        for hard in (False, True):
            t = tamper_bytes(orig, hard)
            img = g.Image(t)
            m = g.analyze(img)[0]
            if m.addr != m0.addr or m.fam != m0.fam:
                msg.append("moduledata mismatch hard=%s" % hard)
            if list(g.functions(img, m)) != f0:
                msg.append("funcs differ hard=%s" % hard)
            want_minor = int(ver.split(".")[1])
            if hard:
                if m.minor != want_minor:
                    msg.append("hard version %s (%s) want %s" % (m.version, m.version_src, ver))
            elif m.version != ver:
                msg.append("version %s want %s" % (m.version, ver))
            g.repair(img)
            # A fully wiped header cannot go back to its exact (padded) start: it must be
            # rebuilt inside [real start, funcnametab - hdrsize] with the original field values
            # (apart from the offsets, which are relative to it) and moduledata[0] pointing at it.
            h = img.word(m0.addr)
            hi = m0.funcnametab[0] - m0.hdrsize
            if not (m0.pcheader <= h <= hi):
                msg.append("header placed at %#x outside %#x..%#x" % (h, m0.pcheader, hi))
            else:
                m.pcheader = h
                want = g.expected_header(img, m, want_minor)
                if img.read(h, m0.hdrsize) != want:
                    msg.append("header inconsistent hard=%s" % hard)
                fixed = 8 + (2 if m0.fam == "1.16" else 3) * img.ptr
                if want[:fixed] != img0.read(m0.pcheader, m0.hdrsize)[:fixed]:
                    msg.append("header fields differ hard=%s" % hard)
            bv = g.read_buildinfo_version(img, m.bi)
            if bv is None or int(bv.split(".")[1]) != want_minor:
                msg.append("buildinfo %s hard=%s" % (bv, hard))
        fails += bool(msg)
        print("%-4s %-9s %-7s %5d funcs %4.1fs  %s  %s" % (
            "FAIL" if msg else "ok", ver, m0.fam, len(f0), time.time() - t0,
            os.path.basename(path), "; ".join(msg)))
    print("\n%d/%d passed" % (len(rows) - fails, len(rows)))


if __name__ == "__main__":
    main()
