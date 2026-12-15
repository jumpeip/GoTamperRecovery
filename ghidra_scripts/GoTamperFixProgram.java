// Repairs tampered Go metadata in the current program, switches its compiler spec to "golang"
// and runs Ghidra's Golang analyzers on it (types, closures, strings, calling conventions).
// Headless args (key:value): version:go1.22.5  analyze:false  force:true
// When the function names are scrambled (go-strip style) it repairs the metadata but leaves the
// compiler spec and Golang analyzers alone, since they would apply the scrambled names over
// Function ID's; force:true switches anyway.
//@category Golang
//@menupath Analysis.Go Tamper Recovery.Repair and switch to Go
import java.util.*;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.util.classfinder.ClassSearcher;
import gotamper.*;

public class GoTamperFixProgram extends GhidraScript {

	@Override
	protected void run() throws Exception {
		Map<String, String> args = new HashMap<>();
		for (String a : getScriptArgs()) {
			int i = a.indexOf(':');
			if (i > 0) {
				args.put(a.substring(0, i), a.substring(i + 1));
			}
		}
		GoRecovery r = GoRecovery.analyze(currentProgram, args.getOrDefault("version", ""),
			monitor);
		if (r == null) {
			popup("No Go moduledata found in this program.");
			return;
		}
		println(r.summary());
		List<GoRecovery.Patch> fix = r.needed();
		Map<Long, byte[]> before = new HashMap<>();
		for (GoRecovery.Patch p : fix) {
			before.put(p.va(), r.m.bytes(p.va(), p.bytes().length));
		}
		r.apply(fix);
		GoMarkup mk = new GoMarkup(r);
		mk.bookmarkPatches(fix, before);
		mk.labelRuntimeTables();
		for (String l : r.describe(fix, "repaired")) {
			println(l);
		}
		for (String l : r.applyRenames()) {
			println(l);
		}
		if (fix.isEmpty() && r.renames.isEmpty()) {
			println("metadata already intact");
		}
		if (r.scrambledNote() != null) {
			println(r.scrambledNote());
			if (!"true".equals(args.get("force"))) {
				println("not switching to golang or running the Golang analyzers " +
					"(they would apply the scrambled names); pass force:true to do it anyway");
				return;
			}
		}

		if (!GoRttiMapper.isGolangProgram(currentProgram)) {
			Language lang = currentProgram.getLanguage();
			CompilerSpecID go = new CompilerSpecID("golang");
			boolean has = lang.getCompatibleCompilerSpecDescriptions()
					.stream()
					.anyMatch(d -> d.getCompilerSpecID().equals(go));
			if (!has) {
				printerr("Language " + lang.getLanguageID() + " has no golang compiler spec");
				return;
			}
			currentProgram.setLanguage(lang, go, false, monitor);
			println("compiler spec switched to golang");
		}
		boolean analyze = !"false".equals(args.get("analyze"));
		if (analyze && (isRunningHeadless() ||
			askYesNo("Go Tamper Recovery", "Run Ghidra's Golang analyzers now?"))) {
			// The analysis manager picked its analyzer list when the program was opened, with
			// the old compiler spec, so the Golang analyzers are not in it: run them one-shot.
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(currentProgram);
			int n = 0;
			for (Analyzer a : ClassSearcher.getInstances(Analyzer.class)) {
				if (a.getName().startsWith("Golang") && a.canAnalyze(currentProgram)) {
					mgr.scheduleOneTimeAnalysis(a, currentProgram.getMemory());
					println("scheduled " + a.getName());
					n++;
				}
			}
			if (n == 0) {
				printerr("no Golang analyzers available");
			}
			mgr.startAnalysis(monitor);
		}
	}
}
