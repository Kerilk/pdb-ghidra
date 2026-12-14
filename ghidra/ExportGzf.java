// Exports the open program as a self-contained Ghidra Zip File (.gzf).
//@category Export

import ghidra.app.script.GhidraScript;
import java.io.File;

public class ExportGzf extends GhidraScript {

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            printerr("ExportGzf requires an open program.");
            return;
        }

        File outFile = null;
        String[] args = getScriptArgs();
        if (args != null && args.length > 0 && args[0] != null && !args[0].isEmpty()) {
            outFile = new File(args[0]);
        }
        if (outFile == null) {
            outFile = askFile("Select output Ghidra Zip File (.gzf)", "Export");
        }

        File parent = outFile.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IllegalStateException("Failed to create output directory: " + parent);
        }
        if (outFile.exists() && !outFile.delete()) {
            throw new IllegalStateException("Failed to overwrite existing file: " + outFile);
        }

        currentProgram.getDomainFile().packFile(outFile, monitor);
        println("ExportGzf: wrote " + outFile.getAbsolutePath() + " (" + outFile.length() + " bytes)");
    }
}
