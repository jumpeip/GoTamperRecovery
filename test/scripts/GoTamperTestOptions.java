// Test helper: args enabled:false turns the Go Tamper Recovery analyzer off.
import ghidra.app.script.GhidraScript;
public class GoTamperTestOptions extends GhidraScript {
	@Override
	protected void run() throws Exception {
		for (String a : getScriptArgs()) {
			if (a.equals("enabled:false")) setAnalysisOption(currentProgram, "Go Tamper Recovery", "false");
		}
	}
}
