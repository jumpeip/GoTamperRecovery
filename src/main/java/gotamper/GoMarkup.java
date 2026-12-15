package gotamper;

import java.util.*;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Puts what {@link GoRecovery} found into the program: labels, functions and names. */
public class GoMarkup {

	public static class Stats {
		public int functions, named, keptExisting, types, itabs;

		@Override
		public String toString() {
			return String.format("%d functions (%d named, %d existing names kept), %d type " +
				"labels, %d itab labels", functions, named, keptExisting, types, itabs);
		}
	}

	public static final String BOOKMARK_CATEGORY = "Go Tamper Recovery";

	private final GoRecovery r;
	private final Program program;
	private final SymbolTable st;

	public GoMarkup(GoRecovery r) {
		this.r = r;
		this.program = r.m.program;
		this.st = program.getSymbolTable();
	}

	/** Labels Ghidra's own Go support looks up by name, plus the buildinfo record. */
	public void labelRuntimeTables() {
		label(r.mod.addr, "runtime.firstmoduledata", true);
		label(r.mod.pcHeader, "runtime.pclntab", true);
		if (r.buildinfo >= 0 && r.readBuildinfoVersion() != null) {
			label(r.buildinfo, "go:buildinfo", false);
		}
	}

	/** Bookmarks each repaired spot with the bytes that were there before. */
	public void bookmarkPatches(List<GoRecovery.Patch> patches, Map<Long, byte[]> before) {
		BookmarkManager bm = program.getBookmarkManager();
		int entryOffs = 0;
		for (GoRecovery.Patch p : patches) {
			if (p.what().equals(GoRecovery.ENTRYOFF)) {
				entryOffs++;
				continue;
			}
			Address a = r.m.addr(p.va());
			byte[] old = before.get(p.va());
			bm.setBookmark(a, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY,
				"Restored " + p.what() + (old != null ? "; original bytes " + hex(old) : ""));
		}
		if (entryOffs > 0) { // one bookmark for all of them, at pclntable
			bm.setBookmark(r.m.addr(r.mod.pclntable.ptr()), BookmarkType.ANALYSIS,
				BOOKMARK_CATEGORY, "Restored _func.entryOff of " + entryOffs +
					" functions from ftab" + (r.entryOffKey != null
							? String.format(" (garble key 0x%08x; stored = entry ^ nameOff*key)",
								r.entryOffKey)
							: ""));
		}
	}

	/** Creates functions at every ftab entry and names them from funcnametab. */
	public void functions(boolean name, boolean replaceAnalysisNames, Stats stats,
			TaskMonitor monitor) {
		FunctionManager fm = program.getFunctionManager();
		AddressSet entries = new AddressSet();
		monitor.initialize(r.funcs.size(), "Go functions from pclntab");
		for (GoModule.Func f : r.funcs) {
			if (monitor.isCancelled()) {
				return;
			}
			monitor.incrementProgress(1);
			Address a = r.m.addr(f.entry());
			if (a == null || !r.m.executable(f.entry())) {
				continue;
			}
			stats.functions++;
			entries.add(a);
			if (!name || r.namesScrambled || f.name() == null || f.name().isEmpty()) {
				continue;
			}
			String n = SymbolUtilities.replaceInvalidChars(f.name(), true);
			Function fn = fm.getFunctionAt(a);
			Symbol cur = fn != null ? fn.getSymbol() : st.getPrimarySymbol(a);
			if (cur != null && cur.getName().equals(n)) {
				continue;
			}
			SourceType src = cur == null ? SourceType.DEFAULT : cur.getSource();
			boolean mayReplace = src == SourceType.DEFAULT ||
				(src == SourceType.ANALYSIS && replaceAnalysisNames);
			if (!mayReplace) {
				stats.keptExisting++;
				continue;
			}
			try {
				if (fn != null) {
					fn.setName(n, SourceType.ANALYSIS);
				}
				else {
					Symbol s = st.createLabel(a, n, SourceType.ANALYSIS);
					s.setPrimary();
				}
				stats.named++;
			}
			catch (Exception e) {
				// duplicate / invalid name: leave the default
			}
		}
		if (!entries.isEmpty()) {
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
			mgr.disassemble(entries);
			mgr.createFunction(entries, false);
		}
	}

	/** type:NAME labels for typelinks entries and go:itab.TYPE,IFACE labels for itabs. */
	public void typesAndItabs(Stats stats, TaskMonitor monitor) {
		try {
			for (long t : r.mod.typelinkTypes()) {
				if (monitor.isCancelled()) {
					return;
				}
				String n = r.mod.typeName(t);
				if (n != null && label(t, "type:" + n, false)) {
					stats.types++;
				}
			}
			for (long it : r.mod.itabs()) {
				if (monitor.isCancelled()) {
					return;
				}
				String iface = r.mod.typeName(r.m.word(it));
				String type = r.mod.typeName(r.m.word(it + r.m.ptr));
				if (iface != null && type != null &&
					label(it, "go:itab." + type + "," + iface, false)) {
					stats.itabs++;
				}
			}
		}
		catch (MemoryAccessException e) {
			// partial markup is fine
		}
	}

	private boolean label(long va, String name, boolean primary) {
		Address a = r.m.addr(va);
		if (a == null) {
			return false;
		}
		String n = SymbolUtilities.replaceInvalidChars(name, true);
		for (Symbol s : st.getSymbols(a)) {
			if (s.getName().equals(n)) {
				return false;
			}
		}
		try {
			Symbol s = st.createLabel(a, n, SourceType.ANALYSIS);
			if (primary) {
				Symbol p = st.getPrimarySymbol(a);
				if (p == null || p.getSource() == SourceType.DEFAULT ||
					p.getSource() == SourceType.ANALYSIS) {
					s.setPrimary();
				}
			}
			return true;
		}
		catch (InvalidInputException e) {
			return false;
		}
	}

	static String hex(byte[] b) {
		StringBuilder sb = new StringBuilder();
		for (byte x : b) {
			sb.append(String.format("%02x", x & 0xFF));
		}
		return sb.toString();
	}
}
