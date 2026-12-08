// Test helper: dumps compiler spec, the analyzer report and every function (entry, name).
// args: out:<file>
import java.io.PrintWriter;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class GoTamperTestDump extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String out = null;
		for (String a : getScriptArgs()) {
			if (a.startsWith("out:")) out = a.substring(4);
		}
		try (PrintWriter pw = new PrintWriter(out, "UTF-8")) {
			pw.println("# cspec " + currentProgram.getCompilerSpec().getCompilerSpecID());
			String rep = currentProgram.getOptions("Program Information").getString("Go Tamper Recovery", "");
			for (String l : rep.split("\n")) pw.println("# report " + l);
			for (String k : currentProgram.getOptions("Program Information").getOptionNames()) {
				if (k.toLowerCase().contains("golang") || k.toLowerCase().startsWith("go ")) {
					pw.println("# info " + k + " = " + currentProgram.getOptions("Program Information").getValueAsString(k));
				}
			}
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				pw.println(Long.toHexString(f.getEntryPoint().getOffset()) + "\t" + f.getName(true));
			}
		}
	}
}
