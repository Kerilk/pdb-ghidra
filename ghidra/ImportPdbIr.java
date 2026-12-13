// Imports repaired PDB types, vtables, functions, globals, and source/line maps from a pdb-export-ghidra JSON IR.
//@category Symbols

import com.google.gson.Gson;
import ghidra.app.script.GhidraScript;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;
import pdbir.IrModel;
import pdbir.SourceMapImporter;
import pdbir.SymbolImporter;
import pdbir.TypeImporter;

public class ImportPdbIr extends GhidraScript {

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            printerr("ImportPdbIr requires an open program.");
            return;
        }

        File irFile = null;
        boolean importLines = true;
        boolean flattenAnon = true;
        TypeImporter.FileGroupingMode fileGroupingMode = TypeImporter.FileGroupingMode.AUTO;

        String[] args = getScriptArgs();
        if (args != null) {
            for (String arg : args) {
                if ("--no-lines".equals(arg)) {
                    importLines = false;
                } else if ("--no-flatten-anon".equals(arg)) {
                    flattenAnon = false;
                } else if ("--group-by-file".equals(arg)) {
                    fileGroupingMode = TypeImporter.FileGroupingMode.ENABLED;
                } else if ("--no-group-by-file".equals(arg)) {
                    fileGroupingMode = TypeImporter.FileGroupingMode.DISABLED;
                } else if (arg != null && !arg.startsWith("-") && irFile == null) {
                    irFile = new File(arg);
                }
            }
        }
        if (irFile == null) {
            irFile = askFile("Select PDB IR JSON file", "Import");
        }
        if (!irFile.isFile()) {
            printerr("IR file not found: " + irFile);
            return;
        }

        long t0 = System.nanoTime();
        IrModel.IrRoot ir;
        try (BufferedReader reader = Files.newBufferedReader(irFile.toPath(), StandardCharsets.UTF_8)) {
            ir = new Gson().fromJson(reader, IrModel.IrRoot.class);
        }
        if (ir == null || ir.schema_version != 1) {
            printerr("Unsupported PDB IR schema version: " + (ir == null ? "null" : ir.schema_version));
            return;
        }

        long tParse = System.nanoTime();
        TypeImporter typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
        typeImporter.importAll(monitor);

        SymbolImporter symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
        symbolImporter.importAll(monitor);

        SourceMapImporter lineImporter = new SourceMapImporter(currentProgram, ir);
        if (importLines) {
            lineImporter.importAll(monitor);
        }
        long tEnd = System.nanoTime();

        println(String.format(Locale.ROOT,
                "ImportPdbIr finished in %.2fs (JSON %.2fs): enums=%d structs=%d unions=%d (anonSynth=%d padded=%d aligned=%d packed=%d) vftables=%d typedefs=%d constants=%d typeSources=%d groupByFile=%s | "
                        + "fields(placed=%d flattened=%d skipped=%d) bitfields(placed=%d failed=%d) | "
                        + "funcs(created=%d updated=%d typed=%d thiscall=%d thisElim=%d deadParams=%d customStorage=%d noRet=%d frameFlags=%d varargs=%d skipped=%d) locals(added=%d skipped=%d) labels=%d thunks=%d | "
                        + "globals(labeled=%d typed=%d skipped=%d) publics=%d (demangled=%d strTyped=%d constTyped=%d) vftablesTyped=%d saveRestSplit=%d importStubsThunked=%d importStubsTyped=%d trapStubs=%d funcsDisasm=%d staleBmCleared=%d tailCalls=%d | "
                        + "files=%d lines(added=%d skipped=%d)",
                (tEnd - t0) / 1e9,
                (tParse - t0) / 1e9,
                typeImporter.enumsCreated,
                typeImporter.structsCreated,
                typeImporter.unionsCreated,
                typeImporter.anonUnionsSynthesized,
                typeImporter.unionsPadded,
                typeImporter.compositesAligned,
                typeImporter.structsPacked,
                typeImporter.vftablesCreated,
                typeImporter.typedefsCreated,
                typeImporter.constantsImported,
                typeImporter.typesWithSource,
                typeImporter.isGroupByFile(),
                typeImporter.fieldsPlaced,
                typeImporter.fieldsFlattened,
                typeImporter.fieldsSkipped,
                typeImporter.bitfieldsPlaced,
                typeImporter.bitfieldsFailed,
                symbolImporter.functionsCreated,
                symbolImporter.functionsUpdated,
                symbolImporter.functionsTyped,
                symbolImporter.functionsThiscall,
                symbolImporter.functionsThisEliminated,
                symbolImporter.functionsDeadParamsDropped,
                symbolImporter.functionsCustomStorage,
                symbolImporter.functionsNoReturn,
                symbolImporter.functionsFrameAnnotated,
                symbolImporter.functionsVarArgs,
                symbolImporter.functionsSkipped,
                symbolImporter.localsImported,
                symbolImporter.localsSkipped,
                symbolImporter.labelsImported,
                symbolImporter.thunksImported,
                symbolImporter.globalsLabeled,
                symbolImporter.globalsTyped,
                symbolImporter.globalsSkipped,
                symbolImporter.publicsLabeled,
                symbolImporter.publicsDemangled,
                symbolImporter.publicStringsTyped,
                symbolImporter.publicConstantsTyped,
                symbolImporter.vftablesTyped,
                symbolImporter.saveRestSplit,
                symbolImporter.importStubsThunked,
                symbolImporter.importStubsTyped,
                symbolImporter.trapStubsMarked,
                symbolImporter.functionsDisassembled,
                symbolImporter.staleBookmarksCleared,
                symbolImporter.tailCallsMarked,
                lineImporter.filesRegistered,
                lineImporter.linesAdded,
                lineImporter.linesSkipped
        ));
    }
}
