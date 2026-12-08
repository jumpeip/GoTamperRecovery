// Writes a copy of the original file with its Go metadata repaired (pcHeader, moduledata
// pointer, buildinfo), for re-import into Ghidra or use with other Go tools.  The program
// itself is not changed.
// Headless args (key:value): out:<path>  version:go1.22.5
//@category Golang
//@menupath Analysis.Go Tamper Recovery.Export repaired file
import java.io.File;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.mem.Memory;
import gotamper.GoRecovery;

public class GoTamperExportRepaired extends GhidraScript {

	@Override
	protected void run() throws Exception {
		Map<String, String> args = new HashMap<>();
		for (String a : getScriptArgs()) {
			int i = a.indexOf(':');
			if (i > 0) {
				args.put(a.substring(0, i), a.substring(i + 1));
			}
		}
		Memory mem = currentProgram.getMemory();
		List<FileBytes> all = mem.getAllFileBytes();
		if (all.isEmpty()) {
			printerr("Program has no original file bytes");
			return;
		}
		FileBytes fb = all.get(0);
		File out = args.containsKey("out") ? new File(args.get("out"))
				: askFile("Repaired file", "Save");

		GoRecovery r = GoRecovery.analyze(currentProgram, args.getOrDefault("version", ""),
			monitor);
		if (r == null) {
			printerr("No Go moduledata found");
			return;
		}
		println(r.summary());
		byte[] data = new byte[(int) fb.getSize()];
		fb.getOriginalBytes(0, data);
		int changed = 0;
		for (GoRecovery.Patch p : r.desired()) {
			AddressSourceInfo info = mem.getAddressSourceInfo(r.m.addr(p.va()));
			long off = info == null ? -1 : info.getFileOffset();
			if (off < 0 || off + p.bytes().length > data.length) {
				printerr("cannot map " + p.what() + " to a file offset; skipped");
				continue;
			}
			if (!Arrays.equals(Arrays.copyOfRange(data, (int) off, (int) off + p.bytes().length),
				p.bytes())) {
				System.arraycopy(p.bytes(), 0, data, (int) off, p.bytes().length);
				println("patched " + p.what() + " at file offset 0x" + Long.toHexString(off));
				changed++;
			}
		}
		Files.write(out.toPath(), data);
		println("wrote " + out + " (" + changed + " patch(es))");
	}
}
