// Imports repaired PDB types, vtables, functions, globals, and source/line maps from a pdb-export-ghidra JSON IR.
//@category Symbols

import com.google.gson.Gson;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import ghidra.app.script.GhidraScript;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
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
        boolean importInlines = true;
        boolean flattenAnon = true;
        TypeImporter.FileGroupingMode fileGroupingMode = TypeImporter.FileGroupingMode.AUTO;

        String[] args = getScriptArgs();
        if (args != null) {
            for (String arg : args) {
                if ("--no-lines".equals(arg)) {
                    importLines = false;
                } else if ("--no-inlines".equals(arg)) {
                    importInlines = false;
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
        Gson gson = new Gson();
        IrModel.IrRoot ir = new IrModel.IrRoot();
        TypeImporter typeImporter = null;
        SymbolImporter symbolImporter = null;
        SourceMapImporter lineImporter = new SourceMapImporter(currentProgram, ir);
        List<String> inlineeNames = new ArrayList<>();
        boolean typesImported = false;
        boolean constantsPending = false;
        boolean schemaSeen = false;

        try (BufferedReader br = Files.newBufferedReader(irFile.toPath(), StandardCharsets.UTF_8);
             JsonReader reader = new JsonReader(br)) {
            reader.beginObject();
            while (reader.hasNext()) {
                monitor.checkCancelled();
                String key = reader.nextName();
                if (reader.peek() == JsonToken.NULL) {
                    reader.nextNull();
                    continue;
                }
                switch (key) {
                    case "schema_version" -> {
                        ir.schema_version = reader.nextInt();
                        schemaSeen = true;
                        if (ir.schema_version != 1) {
                            printerr("Unsupported PDB IR schema version: " + ir.schema_version);
                            return;
                        }
                    }
                    case "metadata" -> {
                        ir.metadata = gson.fromJson(reader, IrModel.Metadata.class);
                        if (ir.types != null && !typesImported) {
                            typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
                            typeImporter.importTypesAndVftables(monitor);
                            symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
                            symbolImporter.indexTypeNamespaces(ir.types);
                            ir.types = null;
                            typesImported = true;
                        }
                    }
                    case "types" -> {
                        List<IrModel.TypeDef> typeList = new ArrayList<>();
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            typeList.add(gson.fromJson(reader, IrModel.TypeDef.class));
                        }
                        reader.endArray();
                        ir.types = typeList;
                        if (ir.metadata != null && !typesImported) {
                            typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
                            typeImporter.importTypesAndVftables(monitor);
                            symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
                            symbolImporter.indexTypeNamespaces(ir.types);
                            ir.types = null;
                            typesImported = true;
                        }
                    }
                    case "typedefs" -> {
                        if (!typesImported) {
                            typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
                            typeImporter.importTypesAndVftables(monitor);
                            symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
                            symbolImporter.indexTypeNamespaces(ir.types);
                            ir.types = null;
                            typesImported = true;
                        }
                        monitor.setMessage("PDB IR: Importing typedefs...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.TypedefEntry te = gson.fromJson(reader, IrModel.TypedefEntry.class);
                            typeImporter.importTypedef(te);
                        }
                        reader.endArray();
                    }
                    case "constants" -> {
                        if (!typesImported) {
                            typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
                            typeImporter.importTypesAndVftables(monitor);
                            symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
                            symbolImporter.indexTypeNamespaces(ir.types);
                            ir.types = null;
                            typesImported = true;
                        }
                        monitor.setMessage("PDB IR: Importing integer constants...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.ConstantEntry ce = gson.fromJson(reader, IrModel.ConstantEntry.class);
                            typeImporter.addConstant(ce);
                            constantsPending = true;
                        }
                        reader.endArray();
                        if (constantsPending) {
                            typeImporter.finishConstants(monitor);
                            constantsPending = false;
                        }
                    }
                    case "source_files" -> {
                        monitor.setMessage("PDB IR: Registering source files...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.SourceFileEntry sfe = gson.fromJson(reader, IrModel.SourceFileEntry.class);
                            lineImporter.registerSourceFile(sfe);
                        }
                        reader.endArray();
                    }
                    case "inlinees" -> {
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            inlineeNames.add(reader.nextString());
                        }
                        reader.endArray();
                    }
                    case "functions" -> {
                        if (symbolImporter == null) {
                            if (typeImporter == null) {
                                typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
                                typeImporter.importTypesAndVftables(monitor);
                            }
                            symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
                            symbolImporter.indexTypeNamespaces(ir.types);
                            ir.types = null;
                            typesImported = true;
                        }
                        monitor.setMessage("PDB IR: Importing functions...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.FunctionEntry fe = gson.fromJson(reader, IrModel.FunctionEntry.class);
                            symbolImporter.importFunction(fe);
                        }
                        reader.endArray();
                    }
                    case "thunks" -> {
                        monitor.setMessage("PDB IR: Importing thunks...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.ThunkEntry te = gson.fromJson(reader, IrModel.ThunkEntry.class);
                            if (symbolImporter != null) {
                                symbolImporter.importThunk(te);
                            }
                        }
                        reader.endArray();
                    }
                    case "globals" -> {
                        monitor.setMessage("PDB IR: Importing global data symbols...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.GlobalEntry ge = gson.fromJson(reader, IrModel.GlobalEntry.class);
                            if (symbolImporter != null) {
                                symbolImporter.importGlobal(ge);
                            }
                        }
                        reader.endArray();
                    }
                    case "publics" -> {
                        monitor.setMessage("PDB IR: Importing fallback public symbols...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.PublicEntry pe = gson.fromJson(reader, IrModel.PublicEntry.class);
                            if (symbolImporter != null) {
                                symbolImporter.importPublic(pe, monitor);
                            }
                        }
                        reader.endArray();
                    }
                    case "labels" -> {
                        monitor.setMessage("PDB IR: Importing top-level code labels...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            IrModel.LabelEntry le = gson.fromJson(reader, IrModel.LabelEntry.class);
                            if (symbolImporter != null) {
                                symbolImporter.importTopLevelLabel(le);
                            }
                        }
                        reader.endArray();
                    }
                    case "call_sites" -> {
                        monitor.setMessage("PDB IR: Applying indirect call-site signatures...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            reader.beginArray();
                            long rva = reader.nextLong();
                            int typeId = (int) reader.nextLong();
                            while (reader.hasNext()) reader.skipValue();
                            reader.endArray();
                            if (symbolImporter != null) {
                                symbolImporter.importCallSite(rva, typeId);
                            }
                        }
                        reader.endArray();
                    }
                    case "heap_alloc_sites" -> {
                        monitor.setMessage("PDB IR: Applying heap allocation annotations...");
                        reader.beginArray();
                        while (reader.hasNext()) {
                            monitor.checkCancelled();
                            reader.beginArray();
                            long rva = reader.nextLong();
                            int instrSize = (int) reader.nextLong();
                            int typeId = (int) reader.nextLong();
                            while (reader.hasNext()) reader.skipValue();
                            reader.endArray();
                            if (symbolImporter != null) {
                                symbolImporter.importHeapAllocSite(rva, instrSize, typeId);
                            }
                        }
                        reader.endArray();
                    }
                    case "inline_sites" -> {
                        if (!importInlines || symbolImporter == null) {
                            reader.skipValue();
                        } else {
                            monitor.setMessage("PDB IR: Annotating inlined call sites...");
                            reader.beginArray();
                            while (reader.hasNext()) {
                                monitor.checkCancelled();
                                reader.beginArray();
                                long rva = reader.nextLong();
                                long len = reader.nextLong();
                                int inlineeIdx = (int) reader.nextLong();
                                int fileId = (int) reader.nextLong();
                                int line = (int) reader.nextLong();
                                while (reader.hasNext()) reader.skipValue();
                                reader.endArray();
                                symbolImporter.importInlineSite(rva, len, inlineeIdx, fileId, line, inlineeNames, lineImporter);
                            }
                            reader.endArray();
                        }
                    }
                    case "line_entries" -> {
                        if (!importLines) {
                            reader.skipValue();
                        } else {
                            monitor.setMessage("PDB IR: Importing C13 line mappings...");
                            reader.beginArray();
                            while (reader.hasNext()) {
                                monitor.checkCancelled();
                                reader.beginArray();
                                long rva = reader.nextLong();
                                long len = reader.nextLong();
                                int fileId = (int) reader.nextLong();
                                int line = (int) reader.nextLong();
                                while (reader.hasNext()) reader.skipValue();
                                reader.endArray();
                                lineImporter.importLineEntry(rva, len, fileId, line);
                            }
                            reader.endArray();
                        }
                    }
                    default -> reader.skipValue();
                }
            }
            reader.endObject();
        }

        if (!schemaSeen || ir.schema_version != 1) {
            printerr("Unsupported PDB IR schema version: " + ir.schema_version);
            return;
        }
        if (typeImporter == null) {
            typeImporter = new TypeImporter(currentProgram, ir, flattenAnon, fileGroupingMode);
            typeImporter.importTypesAndVftables(monitor);
        }
        if (symbolImporter == null) {
            symbolImporter = new SymbolImporter(currentProgram, ir, typeImporter);
        }
        symbolImporter.finishPostPasses(monitor);
        long tEnd = System.nanoTime();

        println(String.format(Locale.ROOT,
                "ImportPdbIr finished in %.2fs: enums=%d structs=%d unions=%d (anonSynth=%d padded=%d aligned=%d packed=%d) vftables=%d typedefs=%d constants=%d typeSources=%d groupByFile=%s | "
                        + "fields(placed=%d flattened=%d skipped=%d) bitfields(placed=%d failed=%d) | "
                        + "funcs(created=%d updated=%d typed=%d thiscall=%d thisElim=%d deadParams=%d customStorage=%d noRet=%d frameFlags=%d varargs=%d skipped=%d) locals(stack=%d reg=%d skipped=%d) labels=%d thunks=%d | "
                        + "globals(labeled=%d typed=%d tls=%d skipped=%d) publics=%d (demangled=%d strTyped=%d constTyped=%d) vftablesTyped=%d callSites(applied=%d skipped=%d) heapAlloc(annotated=%d overridden=%d) inlineSites=%d | "
                        + "saveRestSplit=%d importStubsThunked=%d importStubsTyped=%d trapStubs=%d funcsDisasm=%d staleBmCleared=%d tailCalls=%d | "
                        + "files=%d lines(added=%d skipped=%d)",
                (tEnd - t0) / 1e9,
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
                symbolImporter.regLocalsImported,
                symbolImporter.localsSkipped,
                symbolImporter.labelsImported,
                symbolImporter.thunksImported,
                symbolImporter.globalsLabeled,
                symbolImporter.globalsTyped,
                symbolImporter.tlsGlobalsImported,
                symbolImporter.globalsSkipped,
                symbolImporter.publicsLabeled,
                symbolImporter.publicsDemangled,
                symbolImporter.publicStringsTyped,
                symbolImporter.publicConstantsTyped,
                symbolImporter.vftablesTyped,
                symbolImporter.callSitesApplied,
                symbolImporter.callSitesSkipped,
                symbolImporter.heapAllocSitesAnnotated,
                symbolImporter.heapAllocSitesOverridden,
                symbolImporter.inlineSitesAnnotated,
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
