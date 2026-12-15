// Test helper for Function ID. As -preScript with fidb:<file> it makes that .fidb the only active
// FID database before auto-analysis; as -postScript with fidb:<file> remove:true it unregisters
// it again. With none:true it removes every added .fidb and re-activates Ghidra's own databases
// (run_test.ps1 does this when no -Fidb is given, so runs don't inherit an earlier .fidb).
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.FidFile;
import ghidra.feature.fid.db.FidFileManager;
import ghidra.framework.preferences.Preferences;

public class GoTamperTestFid extends GhidraScript {
	@Override
	protected void run() throws Exception {
		File db = null;
		boolean remove = false, none = false;
		for (String a : getScriptArgs()) {
			if (a.startsWith("fidb:")) db = new File(a.substring(5));
			if (a.equals("remove:true")) remove = true;
			if (a.equals("none:true")) none = true;
		}
		FidFileManager mgr = FidFileManager.getInstance();
		if (none || remove) {
			for (FidFile f : new ArrayList<>(mgr.getUserAddedFiles())) mgr.removeUserFile(f);
			for (FidFile f : mgr.getFidFiles()) f.setActive(true);
			Preferences.store();
			println("GoTamperTestFid: no added FidDbs; Ghidra's own databases active");
			return;
		}
		if (db == null) throw new IllegalArgumentException("fidb:<file> required");
		for (FidFile f : new ArrayList<>(mgr.getUserAddedFiles())) {
			if (!same(f, db)) mgr.removeUserFile(f);
		}
		for (FidFile f : mgr.getFidFiles()) f.setActive(false);
		mgr.addUserFidFile(db).setActive(true);
		Preferences.store();
		println("GoTamperTestFid: " + db + " is the only active FidDb");
	}

	private static boolean same(FidFile f, File db) throws IOException {
		return new File(f.getPath()).getCanonicalPath().equalsIgnoreCase(db.getCanonicalPath());
	}
}
