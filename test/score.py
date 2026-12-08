"""Score a GoTamperTestDump output against the pclntab of the untouched binary.
usage: python test/score.py <funcs.txt> <original binary>"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import gotamper as g  # noqa: E402


def main(dump, binary):
    img = g.Image(open(binary, "rb").read())
    m = g.analyze(img)[0]
    truth = {}
    for a, n in g.functions(img, m):
        truth.setdefault(a, set()).add(n)
    got, cspec = {}, "?"
    for l in open(dump, encoding="utf-8"):
        if l.startswith("# cspec"):
            cspec = l.split()[2]
        if l.startswith("#") or "\t" not in l:
            continue
        a, n = l.rstrip("\n").split("\t", 1)
        got[int(a, 16)] = n.split("::")[-1]
    have = sum(1 for a in truth if a in got)
    named = sum(1 for a, ns in truth.items() if got.get(a) in ns)
    print("%-28s cspec=%-8s truth=%6d  function=%6d (%5.1f%%)  named=%6d (%5.1f%%)" % (
        os.path.basename(dump).replace(".funcs.txt", ""), cspec, len(truth), have,
        100.0 * have / len(truth), named, 100.0 * named / len(truth)))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
