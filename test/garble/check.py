"""Scan and repair every garble build in a folder with tools/gotamper.py.
usage: python test/garble/check.py <outdir> <repaired-dir>
Prints one line per binary (encrypted _func.entryOff count, recovered key) and a total.
Exit status is non-zero if any scan or repair fails."""
import glob
import os
import re
import subprocess
import sys

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "gotamper.py")


def main(out, rep):
    os.makedirs(rep, exist_ok=True)
    rows = []
    for f in sorted(glob.glob(os.path.join(out, "*"))):
        if os.path.isdir(f):
            continue
        n = os.path.basename(f)
        s = subprocess.run([sys.executable, "-I", TOOL, "scan", f], capture_output=True, text=True)
        txt = s.stdout + s.stderr
        enc = re.search(r"ENCRYPTED in (\d+/\d+)", txt)
        key = re.search(r"garble key (0x[0-9a-fA-F]+)", txt)
        base, ext = os.path.splitext(n)
        r = subprocess.run([sys.executable, "-I", TOOL, "repair", f,
                            os.path.join(rep, base + "_repaired" + ext)], capture_output=True, text=True)
        ok = s.returncode == 0 and r.returncode == 0 and key is not None
        rows.append(ok)
        print("%-44s %-4s encrypted=%-12s key=%s" % (n, "ok" if ok else "FAIL",
                                                   enc.group(1) if enc else "-", key.group(1) if key else "-"))
    print("TOTAL %d  ok %d  failed %d" % (len(rows), sum(rows), len(rows) - sum(rows)))
    return 0 if all(rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
