package gotamper;

import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.services.*;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Recovers Go runtime metadata that a protector has tampered with (wiped pclntab magic and
 * header, cleared moduledata.pcHeader pointer, removed buildinfo / build ID, renamed or missing
 * sections).  Runs before Ghidra's "Golang Symbols" analyzer so that, when the program is
 * marked as Go, the built-in support finds a repaired pclntab; and names functions, types and
 * itabs itself so the result is useful even when it is not.
 */
public class GoTamperAnalyzer extends AbstractAnalyzer {

	static final String NAME = "Go Tamper Recovery";
	static final String DESCRIPTION =
		"Finds Go runtime metadata (moduledata / pclntab) by structure, without trusting the " +
			"pclntab magic, the pcHeader pointer, section names or buildinfo, which protectors " +
			"wipe. Repairs those in memory so Ghidra's Go analyzers work, and names functions, " +
			"types and itabs from the runtime tables.";

	static final String OPT_REPAIR = "Repair metadata in memory";
	static final String OPT_NAMES = "Name functions from pclntab";
	static final String OPT_REPLACE = "Replace other analysis names";
	static final String OPT_TYPES = "Label types and itabs";
	static final String OPT_VERSION = "Go version override";

	/** Program Information entry with the result. */
	static final String PROP = "Go Tamper Recovery";

	private boolean repair = true, names = true, replace = true, types = true;
	private String versionOverride = "";

	public GoTamperAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setSupportsOneTimeAnalysis();
		// Ghidra's Golang Symbols analyzer runs at FORMAT_ANALYSIS.after().after()
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
	}

	@Override
	public boolean canAnalyze(Program program) {
		int p = program.getDefaultPointerSize();
		return (p == 4 || p == 8) && !program.getMemory().isBigEndian();
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		return looksLikeGo(program);
	}

	/**
	 * Cheap probes for a Go binary: a runtime function name in the pclntab, or the buildinfo
	 * magic. garble -tiny removes runtime.goexit (unexported names) but keeps the buildinfo; a
	 * protector that wipes the buildinfo usually leaves the names.
	 */
	private static final byte[][] PROBES = {
		"runtime.goexit".getBytes(StandardCharsets.US_ASCII),
		"\u00ff Go buildinf:".getBytes(StandardCharsets.ISO_8859_1) };

	static boolean looksLikeGo(Program program) {
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			if (!b.isInitialized() || b.isExecute()) {
				continue;
			}
			for (byte[] probe : PROBES) {
				if (program.getMemory()
						.findBytes(b.getStart(), b.getEnd(), probe, null, true,
							TaskMonitor.DUMMY) != null) {
					return true;
				}
			}
		}
		return false;
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPT_REPAIR, repair, null,
			"Rewrite the pcHeader, moduledata.pcHeader pointer and buildinfo header in program " +
				"memory (the original bytes are kept in a bookmark at each spot).");
		options.registerOption(OPT_NAMES, names, null,
			"Create functions at every pclntab entry and name them.");
		options.registerOption(OPT_REPLACE, replace, null,
			"Let pclntab names replace names other analyzers gave (user and imported names " +
				"are never touched).");
		options.registerOption(OPT_TYPES, types, null,
			"Add type:NAME labels for typelinks and go:itab labels for itablinks (Go < 1.27).");
		options.registerOption(OPT_VERSION, versionOverride, null,
			"Go version to assume (e.g. go1.22.5) when the binary carries none. Empty = detect " +
				"from buildinfo, version strings, or runtime function markers.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		repair = options.getBoolean(OPT_REPAIR, repair);
		names = options.getBoolean(OPT_NAMES, names);
		replace = options.getBoolean(OPT_REPLACE, replace);
		types = options.getBoolean(OPT_TYPES, types);
		versionOverride = options.getString(OPT_VERSION, versionOverride);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) {
		try {
			monitor.setMessage("Go Tamper Recovery: scanning for moduledata");
			GoRecovery r = GoRecovery.analyze(program, versionOverride, monitor);
			if (r == null) {
				log.appendMsg(NAME, "No Go moduledata found");
				return false;
			}
			List<String> report = new ArrayList<>();
			report.add(r.summary());
			GoMarkup mk = new GoMarkup(r);

			List<GoRecovery.Patch> fix = r.needed();
			if (!fix.isEmpty()) {
				if (repair) {
					Map<Long, byte[]> before = new HashMap<>();
					for (GoRecovery.Patch p : fix) {
						before.put(p.va(), r.m.bytes(p.va(), p.bytes().length));
					}
					r.apply(fix);
					mk.bookmarkPatches(fix, before);
					report.addAll(r.describe(fix, "repaired"));
				}
				else {
					report.addAll(r.describe(fix, "tampered (not repaired)"));
				}
			}
			if (repair) {
				report.addAll(r.applyRenames());
			}
			if (fix.isEmpty() && (r.renames.isEmpty() || !repair)) {
				report.add("metadata intact, nothing to repair");
			}
			mk.labelRuntimeTables();
			if (r.scrambledNote() != null) {
				report.add(r.scrambledNote());
			}

			GoMarkup.Stats stats = new GoMarkup.Stats();
			if (names) {
				mk.functions(true, replace, stats, monitor);
			}
			if (types) {
				mk.typesAndItabs(stats, monitor);
			}
			report.add(stats.toString());
			Options info = program.getOptions(Program.PROGRAM_INFO);
			if (fix.isEmpty() && stats.named == 0 && stats.types == 0 &&
				!info.getString(PROP, "").isEmpty()) {
				return true; // re-run triggered by our own memory writes: keep the first report
			}
			if (!GoRttiMapper.isGolangProgram(program) && !r.namesScrambled) {
				report.add("program is not marked as Go (compiler spec 'golang'), so Ghidra's " +
					"Golang analyzers will not run on it: run GoTamperFixProgram.java to " +
					"switch it and re-analyze, or GoTamperExportRepaired.java to write a " +
					"repaired file for re-import");
			}
			String text = String.join("\n", report);
			info.setString(PROP, text);
			for (String l : report) {
				log.appendMsg(NAME, l);
			}
			Msg.info(this, NAME + ":\n" + text);
			return true;
		}
		catch (MemoryAccessException e) {
			log.appendMsg(NAME, "Failed: " + e.getMessage());
			return false;
		}
	}
}
