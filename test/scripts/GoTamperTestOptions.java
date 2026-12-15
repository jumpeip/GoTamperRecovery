// Test helper: args enabled:false turns the Go Tamper Recovery analyzer off; names:false keeps it
// from naming functions from the pclntab.
import ghidra.app.script.GhidraScript;
public class GoTamperTestOptions extends GhidraScript {
	@Override
	protected void run() throws Exception {
		for (String a : getScriptArgs()) {
			if (a.equals("enabled:false")) setAnalysisOption(currentProgram, "Go Tamper Recovery", "false");
			if (a.equals("names:false")) setAnalysisOption(currentProgram,
				"Go Tamper Recovery.Name functions from pclntab", "false");
		}
	}
}
