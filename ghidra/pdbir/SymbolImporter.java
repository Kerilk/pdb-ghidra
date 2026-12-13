package pdbir;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemangledString;
import ghidra.app.util.demangler.microsoft.MicrosoftDemangler;
import ghidra.app.util.demangler.microsoft.MicrosoftDemanglerOptions;
import ghidra.app.util.demangler.microsoft.MicrosoftMangledContext;
import ghidra.program.database.data.DataTypeUtilities;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.task.TaskMonitor;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Applies namespaces/GhidraClasses, function definitions/signatures/parameters,
 * typed global data, and fallback public labels from the PDB IR.
 */
public final class SymbolImporter {

    private final Program program;
    private final IrModel.IrRoot ir;
    private final TypeImporter types;
    private final SymbolTable symTab;
    private final FunctionManager funcMgr;
    private final Memory memory;
    private final Address imageBase;

    private final Map<String, Namespace> nsCache = new HashMap<>();
    private final Set<String> classScopedPaths = new HashSet<>();
    private final Set<Long> occupiedFunctionStarts = new HashSet<>();
    private final MicrosoftDemangler demangler;
    private final MicrosoftDemanglerOptions demanglerOpts;

    public int functionsCreated;
    public int functionsUpdated;
    public int functionsTyped;
    public int functionsThiscall;
    public int functionsVarArgs;
    public int functionsSkipped;
    public int functionsThisEliminated;
    public int functionsDeadParamsDropped;
    public int functionsCustomStorage;
    public int functionsNoReturn;
    public int functionsFrameAnnotated;
    public int localsImported;
    public int localsSkipped;
    public int labelsImported;
    public int thunksImported;
    public int thunksSkipped;
    public int globalsLabeled;
    public int globalsTyped;
    public int globalsSkipped;
    public int publicsLabeled;
    public int publicsDemangled;
    public int publicStringsTyped;
    public int publicConstantsTyped;
    public int publicsSkipped;
    public int vftablesTyped;
    public int saveRestSplit;
    public int importStubsThunked;
    public int importStubsTyped;
    public int trapStubsMarked;
    public int functionsDisassembled;
    public int staleBookmarksCleared;
    public int tailCallsMarked;

    public SymbolImporter(Program program, IrModel.IrRoot ir, TypeImporter types) {
        this.program = program;
        this.ir = ir;
        this.types = types;
        this.symTab = program.getSymbolTable();
        this.funcMgr = program.getFunctionManager();
        this.memory = program.getMemory();
        this.imageBase = program.getImageBase();
        this.demangler = new MicrosoftDemangler();
        this.demanglerOpts = demangler.createDefaultOptions();
        this.demanglerOpts.setApplySignature(false);
        this.demanglerOpts.setDoDisassembly(false);
        this.demanglerOpts.setApplyCallingConvention(false);
    }

    public void importAll(TaskMonitor monitor) throws Exception {
        indexClassNamespaces();

        monitor.setMessage("PDB IR: Importing functions...");
        importFunctions(monitor);

        monitor.setMessage("PDB IR: Importing thunks...");
        importThunks(monitor);

        monitor.setMessage("PDB IR: Importing top-level code labels...");
        importTopLevelLabels(monitor);

        monitor.setMessage("PDB IR: Importing global data symbols...");
        importGlobals(monitor);

        monitor.setMessage("PDB IR: Importing fallback public symbols...");
        importPublics(monitor);

        monitor.setMessage("PDB IR: Splitting multi-entry save/restore helpers...");
        splitSaveRestHelpers(monitor);

        boolean isPowerPc = ir.metadata != null && ir.metadata.machine != null
                && ir.metadata.machine.toLowerCase(Locale.ROOT).startsWith("powerpc");
        if (isPowerPc) {
            monitor.setMessage("PDB IR: Applying Xbox 360 import stub thunks and signatures...");
            XenonImportSignatures.Result stubRes = XenonImportSignatures.apply(program, types, monitor);
            importStubsThunked = stubRes.stubsThunked();
            importStubsTyped = stubRes.signaturesApplied();

            monitor.setMessage("PDB IR: Marking PowerPC unconditional trap stubs...");
            markUnconditionalTrapStubs(monitor);
        }

        monitor.setMessage("PDB IR: Disassembling undecoded function entries...");
        disassembleUndecodedFunctions(monitor);

        monitor.setMessage("PDB IR: Cleaning stale NoReturn fallthrough bookmarks...");
        cleanupNoReturnFallthroughBookmarks(monitor);

        if (isPowerPc) {
            monitor.setMessage("PDB IR: Marking PowerPC tail-call branches...");
            markTailCalls(monitor);
        }
    }

    private void indexClassNamespaces() {
        if (ir.types == null) {
            return;
        }
        for (IrModel.TypeDef td : ir.types) {
            if (TypeImporter.isStructKind(td.kind)) {
                if (td.short_name == null || td.short_name.isEmpty() || td.anonymous) {
                    continue;
                }
                StringBuilder sb = new StringBuilder();
                if (td.namespace != null) {
                    for (String p : td.namespace) {
                        sb.append(sanitizeSymbolName(p, "_ns")).append("::");
                    }
                }
                sb.append(sanitizeSymbolName(td.short_name, "_cls"));
                classScopedPaths.add(sb.toString());
            }
        }
        if (ir.functions != null) {
            for (IrModel.FunctionEntry fn : ir.functions) {
                if (fn.type_id != null && fn.namespace != null && !fn.namespace.isEmpty()) {
                    DataType dt = types.resolve(fn.type_id);
                    if (dt instanceof FunctionDefinition fdef) {
                        ParameterDefinition[] args = fdef.getArguments();
                        if (args.length > 0 && "this".equals(args[0].getName())) {
                            StringBuilder sb = new StringBuilder();
                            for (int i = 0; i < fn.namespace.size(); i++) {
                                if (i > 0) sb.append("::");
                                sb.append(sanitizeSymbolName(fn.namespace.get(i), "_ns"));
                            }
                            classScopedPaths.add(sb.toString());
                        }
                    }
                }
            }
        }
    }

    private void importFunctions(TaskMonitor monitor) throws Exception {
        if (ir.functions == null) {
            return;
        }
        for (IrModel.FunctionEntry f : ir.functions) {
            monitor.checkCancelled();
            if (f.rva <= 0) {
                functionsSkipped++;
                continue;
            }
            Address addr = imageBase.add(f.rva);
            MemoryBlock blk = memory.getBlock(addr);
            if (blk == null || !blk.isExecute()) {
                functionsSkipped++;
                continue;
            }

            occupiedFunctionStarts.add(f.rva);
            Namespace ns = resolveNamespace(f.namespace);
            String name = sanitizeSymbolName(f.short_name, "func_" + Long.toHexString(f.rva));

            Function fn = funcMgr.getFunctionAt(addr);
            if (fn == null) {
                long span = Math.max(1L, f.size);
                Address end = addr.add(span - 1);
                if (end.compareTo(blk.getEnd()) > 0) {
                    end = blk.getEnd();
                }
                try {
                    fn = funcMgr.createFunction(name, ns, addr, new AddressSet(addr, end), SourceType.IMPORTED);
                    functionsCreated++;
                } catch (Exception ex) {
                    // Fallback to minimal 1-byte body if pre-existing body overlaps
                    try {
                        fn = funcMgr.createFunction(name, ns, addr, new AddressSet(addr, addr), SourceType.IMPORTED);
                        functionsCreated++;
                    } catch (Exception ex2) {
                        functionsSkipped++;
                        continue;
                    }
                }
            } else {
                try {
                    if (!fn.isThunk()) {
                        fn.setName(name, SourceType.IMPORTED);
                        fn.setParentNamespace(ns);
                        if (f.size > 0 && fn.getBody().getNumAddresses() < f.size) {
                            Address end = addr.add(f.size - 1);
                            if (end.compareTo(blk.getEnd()) > 0) {
                                end = blk.getEnd();
                            }
                            FunctionIterator after = funcMgr.getFunctions(addr.add(1), true);
                            if (after.hasNext()) {
                                Function nextFn = after.next();
                                Address beforeNext = nextFn.getEntryPoint().previous();
                                if (beforeNext != null && beforeNext.compareTo(addr) >= 0 && beforeNext.compareTo(end) < 0) {
                                    end = beforeNext;
                                }
                            }
                            if (end.compareTo(addr) >= 0) {
                                fn.setBody(new AddressSet(addr, end));
                            }
                        }
                    }
                    functionsUpdated++;
                } catch (Exception ignored) {
                }
            }

            if (fn != null && !fn.isThunk() && f.type_id != null) {
                applyFunctionSignature(fn, f);
            }
            if (fn != null && !fn.isThunk()) {
                if (f.no_return) {
                    fn.setNoReturn(true);
                    functionsNoReturn++;
                }
                if (f.frame_flags != null && !f.frame_flags.isEmpty()) {
                    annotateFrameFlags(fn, f.frame_flags);
                }
                if (f.locals != null && !f.locals.isEmpty()) {
                    importFunctionLocals(fn, f);
                }
            }
            if (fn != null && f.labels != null && !f.labels.isEmpty()) {
                importFunctionLabels(fn, f.labels);
            }
        }
    }

    private static boolean isUntypedAsmPlaceholder(IrModel.TypeDef tdef, IrModel.FunctionEntry f) {
        return tdef != null
                && "procedure".equals(tdef.kind)
                && "ppccall".equals(tdef.calling_convention)
                && tdef.return_type_id != null
                && tdef.return_type_id == 3
                && (tdef.arg_type_ids == null || tdef.arg_type_ids.isEmpty())
                && (f.params == null || f.params.isEmpty());
    }

    private void applyFunctionSignature(Function fn, IrModel.FunctionEntry f) {
        if (isUntypedAsmPlaceholder(types.getTypeDef(f.type_id), f)) {
            return;
        }
        DataType dt = types.resolve(f.type_id);
        if (!(dt instanceof FunctionDefinition fdef)) {
            return;
        }
        try {
            DataType retDt = fdef.getReturnType();
            ReturnParameterImpl retVar = new ReturnParameterImpl(retDt, program);

            ParameterDefinition[] sigArgs = fdef.getArguments();
            List<Variable> params = new ArrayList<>(sigArgs.length);
            List<IrModel.VarEntry> liveVarEntries = new ArrayList<>(sigArgs.length);

            boolean hasThis = sigArgs.length > 0 && "this".equals(sigArgs[0].getName());
            boolean dropThis = hasThis && f.this_eliminated;
            int irParamOffset = 0;
            for (int i = 0; i < sigArgs.length; i++) {
                ParameterDefinition pdef = sigArgs[i];
                String pname = pdef.getName();
                DataType ptype = types.sanitizeParamDataType(pdef.getDataType());

                if (hasThis && i == 0) {
                    irParamOffset = 1;
                    if (dropThis) {
                        functionsThisEliminated++;
                        continue;
                    }
                    params.add(new ParameterImpl(pname, ptype, program, SourceType.IMPORTED));
                    liveVarEntries.add(null);
                    continue;
                }

                int pi = i - irParamOffset;
                IrModel.VarEntry iv = (f.params != null && pi >= 0 && pi < f.params.size()) ? f.params.get(pi) : null;
                if (iv != null && iv.dead) {
                    functionsDeadParamsDropped++;
                    continue;
                }
                if (iv != null && iv.name != null && !iv.name.isEmpty()) {
                    pname = sanitizeSymbolName(iv.name, pname);
                }
                params.add(new ParameterImpl(pname, ptype, program, SourceType.IMPORTED));
                liveVarEntries.add(iv);
            }

            boolean keepThis = hasThis && !dropThis;
            boolean shiftedForHiddenRet = false;
            if (retDt instanceof Composite && retDt.getLength() > 0 && retDt.getLength() <= 16) {
                if (keepThis) {
                    shiftedForHiddenRet = "r4".equals(f.this_register);
                } else {
                    shiftedForHiddenRet = "r4".equals(firstLiveGprRegister(liveVarEntries));
                }
            }
            if (shiftedForHiddenRet
                    && tryApplyHiddenReturnCustomStorage(fn, f, fdef, retDt, keepThis, params, liveVarEntries)) {
                return;
            }

            String cc = types.getDefaultCallingConventionName();
            if (!dropThis && fdef.getCallingConventionName() != null && !fdef.getCallingConventionName().isEmpty()) {
                cc = fdef.getCallingConventionName();
            }

            List<Variable> finalParams = params;
            String finalCc = cc;
            boolean usedThiscall = false;
            if ("__thiscall".equals(cc) && keepThis) {
                DataType origThisDt = sigArgs[0].getDataType();
                DataType origThisBase = (origThisDt instanceof Pointer ptr) ? ptr.getDataType() : null;
                boolean matchesClassStruct = false;
                if (fn.getParentNamespace() instanceof GhidraClass gc && origThisBase instanceof Structure) {
                    Structure found = DataTypeUtilities.findExistingClassStruct(program.getDataTypeManager(), gc);
                    matchesClassStruct = origThisBase.equals(found);
                }
                if (matchesClassStruct) {
                    finalParams = params.subList(1, params.size());
                    usedThiscall = true;
                } else {
                    finalCc = types.getDefaultCallingConventionName();
                }
            }

            fn.updateFunction(finalCc, retVar, finalParams, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.IMPORTED);
            if (usedThiscall) {
                functionsThiscall++;
            }
            if (fdef.hasVarArgs()) {
                fn.setVarArgs(true);
                functionsVarArgs++;
            }
            functionsTyped++;
        } catch (Exception ignored) {
        }
    }

    private String firstLiveGprRegister(List<IrModel.VarEntry> liveVarEntries) {
        for (IrModel.VarEntry iv : liveVarEntries) {
            if (iv != null && "register".equals(iv.storage) && iv.register != null && iv.register.startsWith("r")) {
                return iv.register;
            }
        }
        return null;
    }

    private boolean tryApplyHiddenReturnCustomStorage(
            Function fn,
            IrModel.FunctionEntry f,
            FunctionDefinition fdef,
            DataType retDt,
            boolean keepThis,
            List<Variable> params,
            List<IrModel.VarEntry> liveVarEntries) {
        try {
            Register r3 = program.getRegister("r3");
            if (r3 == null) {
                return false;
            }
            DataType ptrRet = new PointerDataType(retDt, program.getDataTypeManager());
            ReturnParameterImpl customRet = new ReturnParameterImpl(ptrRet, r3, program);
            List<Variable> customParams = new ArrayList<>(params.size() + 1);
            customParams.add(new ParameterImpl("__return_storage_ptr__", ptrRet, r3, program, SourceType.IMPORTED));

            for (int k = 0; k < params.size(); k++) {
                Variable orig = params.get(k);
                String pname = orig.getName();
                DataType ptype = orig.getDataType();
                if (k == 0 && keepThis) {
                    Register reg = resolveProgramRegister(f.this_register);
                    if (reg == null) {
                        return false;
                    }
                    customParams.add(new ParameterImpl(pname, ptype, reg, program, SourceType.IMPORTED));
                } else {
                    IrModel.VarEntry iv = liveVarEntries.get(k);
                    if (iv == null) {
                        return false;
                    }
                    if ("register".equals(iv.storage)) {
                        Register reg = resolveProgramRegister(iv.register);
                        if (reg == null) {
                            return false;
                        }
                        customParams.add(new ParameterImpl(pname, ptype, reg, program, SourceType.IMPORTED));
                    } else if ("stack".equals(iv.storage) && "r1".equals(iv.register)
                            && f.frame_size != null && iv.offset != null && iv.offset >= f.frame_size + 0x14) {
                        int stackOff = iv.offset - f.frame_size;
                        customParams.add(new ParameterImpl(pname, ptype, stackOff, program, SourceType.IMPORTED));
                    } else {
                        return false;
                    }
                }
            }

            fn.updateFunction(types.getDefaultCallingConventionName(), customRet, customParams,
                    FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.IMPORTED);
            if (fdef.hasVarArgs()) {
                fn.setVarArgs(true);
                functionsVarArgs++;
            }
            functionsCustomStorage++;
            functionsTyped++;
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    private Register resolveProgramRegister(String irReg) {
        if (irReg == null || irReg.isEmpty()) {
            return null;
        }
        Register reg = program.getRegister(irReg);
        if (reg != null) {
            return reg;
        }
        if (irReg.startsWith("v") && irReg.length() > 1) {
            try {
                int idx = Integer.parseInt(irReg.substring(1));
                if (idx >= 0 && idx <= 31) {
                    return program.getRegister("vs" + (32 + idx));
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return null;
    }

    private void importFunctionLocals(Function fn, IrModel.FunctionEntry f) {
        if (f.frame_flags != null && f.frame_flags.contains("naked")) {
            return;
        }
        boolean isPpc = ir.metadata != null && ir.metadata.machine != null
                && ir.metadata.machine.toLowerCase(java.util.Locale.ROOT).startsWith("powerpc");

        record LocalCandidate(String name, DataType dt, int stackOffset, int length) {}
        List<LocalCandidate> candidates = new ArrayList<>();
        for (IrModel.VarEntry v : f.locals) {
            if (v == null || v.dead || v.offset == null) {
                continue;
            }
            int stackOff;
            if (isPpc) {
                if (!"stack".equals(v.storage) || !"r1".equals(v.register)
                        || f.frame_size == null || v.offset >= f.frame_size) {
                    continue;
                }
                stackOff = v.offset - f.frame_size;
            } else {
                boolean isBpRel = "bprel".equals(v.storage)
                        || ("stack".equals(v.storage) && ("ebp".equals(v.register) || "rbp".equals(v.register)));
                if (!isBpRel) {
                    continue;
                }
                stackOff = v.offset;
            }
            if (stackOff >= 0) {
                continue;
            }
            DataType dt = v.type_id != null ? types.resolve(v.type_id) : null;
            if (dt == null || dt == DataType.DEFAULT || dt == VoidDataType.dataType || dt.getLength() <= 0) {
                continue;
            }
            String rawName = (v.name != null && !v.name.isEmpty())
                    ? v.name
                    : ("local_" + Integer.toHexString(-stackOff));
            candidates.add(new LocalCandidate(sanitizeSymbolName(rawName, "local_var"), dt, stackOff, dt.getLength()));
        }
        if (candidates.isEmpty()) {
            return;
        }

        // Prefer lower offsets first and larger composite types when lexical blocks reuse the exact same slot.
        candidates.sort(Comparator.comparingInt(LocalCandidate::stackOffset)
                .thenComparingInt(c -> -c.length()));

        Set<String> usedNames = new HashSet<>();
        usedNames.add("this");
        List<int[]> occupied = new ArrayList<>();
        for (Parameter p : fn.getParameters()) {
            usedNames.add(p.getName());
            if (p.isStackVariable()) {
                int s = p.getStackOffset();
                occupied.add(new int[]{s, s + Math.max(1, p.getLength())});
            }
        }
        for (Variable existing : fn.getLocalVariables()) {
            usedNames.add(existing.getName());
            if (existing.isStackVariable()) {
                int s = existing.getStackOffset();
                occupied.add(new int[]{s, s + Math.max(1, existing.getLength())});
            }
        }

        for (LocalCandidate c : candidates) {
            int cStart = c.stackOffset();
            int cEnd = cStart + c.length();
            boolean overlaps = false;
            for (int[] sp : occupied) {
                if (cStart < sp[1] && sp[0] < cEnd) {
                    overlaps = true;
                    break;
                }
            }
            if (overlaps) {
                localsSkipped++;
                continue;
            }
            String uniqueName = c.name();
            int suffix = 1;
            while (!usedNames.add(uniqueName)) {
                uniqueName = c.name() + "_" + suffix++;
            }
            try {
                LocalVariableImpl lv = new LocalVariableImpl(uniqueName, c.dt(), cStart, program, SourceType.IMPORTED);
                fn.addLocalVariable(lv, SourceType.IMPORTED);
                occupied.add(new int[]{cStart, cEnd});
                localsImported++;
            } catch (Exception ex) {
                localsSkipped++;
            }
        }
    }

    private void annotateFrameFlags(Function fn, List<String> frameFlags) {
        String note = "PDB frame flags: " + String.join(", ", frameFlags);
        String existing = fn.getComment();
        if (existing != null && existing.contains(note)) {
            return;
        }
        String updated = (existing == null || existing.isBlank()) ? note : (existing + "\n" + note);
        fn.setComment(updated);
        functionsFrameAnnotated++;
    }

    private void importFunctionLabels(Function fn, List<IrModel.LabelEntry> labels) {
        for (IrModel.LabelEntry lbl : labels) {
            if (lbl == null || lbl.rva <= 0 || lbl.name == null || lbl.name.isEmpty()) {
                continue;
            }
            Address laddr = imageBase.add(lbl.rva);
            if (laddr.equals(fn.getEntryPoint())) {
                continue;
            }
            MemoryBlock blk = memory.getBlock(laddr);
            if (blk == null || !blk.isExecute()) {
                continue;
            }
            String clean = sanitizeSymbolName(lbl.name, "lbl_" + Long.toHexString(lbl.rva));
            if (symTab.getSymbol(clean, laddr, fn) != null) {
                continue;
            }
            try {
                symTab.createLabel(laddr, clean, fn, SourceType.IMPORTED);
                labelsImported++;
            } catch (Exception ignored) {
            }
        }
    }

    private void importTopLevelLabels(TaskMonitor monitor) throws Exception {
        if (ir.labels == null || ir.labels.isEmpty()) {
            return;
        }
        Namespace globalNs = program.getGlobalNamespace();
        for (IrModel.LabelEntry lbl : ir.labels) {
            monitor.checkCancelled();
            if (lbl == null || lbl.rva <= 0 || lbl.name == null || lbl.name.isEmpty()) {
                continue;
            }
            Address laddr = imageBase.add(lbl.rva);
            MemoryBlock blk = memory.getBlock(laddr);
            if (blk == null || !blk.isExecute()) {
                continue;
            }
            String clean = sanitizeSymbolName(lbl.name, "lbl_" + Long.toHexString(lbl.rva));
            if (symTab.getSymbol(clean, laddr, globalNs) != null) {
                continue;
            }
            try {
                Symbol existingPrimary = symTab.getPrimarySymbol(laddr);
                Symbol created = symTab.createLabel(laddr, clean, globalNs, SourceType.IMPORTED);
                if (existingPrimary == null || existingPrimary.getSource() == SourceType.DEFAULT) {
                    created.setPrimary();
                }
                labelsImported++;
            } catch (Exception ignored) {
            }
        }
    }

    private void importGlobals(TaskMonitor monitor) throws Exception {
        if (ir.globals == null) {
            return;
        }
        for (IrModel.GlobalEntry g : ir.globals) {
            monitor.checkCancelled();
            if (g.rva <= 0) {
                globalsSkipped++;
                continue;
            }
            Address addr = imageBase.add(g.rva);
            MemoryBlock blk = memory.getBlock(addr);
            if (blk == null) {
                globalsSkipped++;
                continue;
            }

            Namespace ns = resolveNamespace(g.namespace);
            String name = sanitizeSymbolName(g.short_name, "dat_" + Long.toHexString(g.rva));
            try {
                Symbol existing = symTab.getPrimarySymbol(addr);
                if (existing == null || existing.getSource() == SourceType.DEFAULT) {
                    Symbol sym = symTab.createLabel(addr, name, ns, SourceType.IMPORTED);
                    sym.setPrimary();
                } else if (!occupiedFunctionStarts.contains(g.rva)) {
                    symTab.createLabel(addr, name, ns, SourceType.IMPORTED);
                }
                globalsLabeled++;
            } catch (Exception ex) {
                globalsSkipped++;
                continue;
            }

            if (!blk.isExecute() && g.type_id != null && g.type_id != 0) {
                DataType dt = types.resolve(g.type_id);
                int len = dt != null ? dt.getLength() : 0;
                if (len > 0 && dt != DataType.DEFAULT) {
                    Address end = addr.add(len - 1);
                    if (end.compareTo(blk.getEnd()) <= 0 && DataUtilities.isUndefinedRange(program, addr, end)) {
                        try {
                            DataUtilities.createData(program, addr, dt, len, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
                            globalsTyped++;
                        } catch (Exception ignored) {
                        }
                    }
                }
            } else {
                tryTypeConstantPoolSymbol(addr, blk, g.name != null ? g.name : g.short_name);
            }
        }
    }

    private void importThunks(TaskMonitor monitor) throws Exception {
        if (ir.thunks == null) {
            return;
        }
        for (IrModel.ThunkEntry t : ir.thunks) {
            monitor.checkCancelled();
            if (t.rva <= 0 || occupiedFunctionStarts.contains(t.rva)) {
                continue;
            }
            Address addr = imageBase.add(t.rva);
            MemoryBlock blk = memory.getBlock(addr);
            if (blk == null || !blk.isExecute()) {
                thunksSkipped++;
                continue;
            }
            Namespace ns = resolveNamespace(t.namespace);
            String name = sanitizeSymbolName(t.short_name, "thunk_" + Long.toHexString(t.rva));
            Function fn = funcMgr.getFunctionAt(addr);
            if (fn == null) {
                long span = Math.max(1L, t.size);
                Address end = addr.add(span - 1);
                if (end.compareTo(blk.getEnd()) > 0) {
                    end = blk.getEnd();
                }
                try {
                    funcMgr.createFunction(name, ns, addr, new AddressSet(addr, end), SourceType.IMPORTED);
                    occupiedFunctionStarts.add(t.rva);
                    thunksImported++;
                } catch (Exception ex) {
                    try {
                        funcMgr.createFunction(name, ns, addr, new AddressSet(addr, addr), SourceType.IMPORTED);
                        occupiedFunctionStarts.add(t.rva);
                        thunksImported++;
                    } catch (Exception ex2) {
                        thunksSkipped++;
                    }
                }
            } else {
                try {
                    if (!fn.isThunk()) {
                        fn.setName(name, SourceType.IMPORTED);
                        fn.setParentNamespace(ns);
                    }
                    occupiedFunctionStarts.add(t.rva);
                    thunksImported++;
                } catch (Exception ex) {
                    thunksSkipped++;
                }
            }
        }
    }

    private void importPublics(TaskMonitor monitor) throws Exception {
        if (ir.publics == null) {
            return;
        }
        for (IrModel.PublicEntry p : ir.publics) {
            monitor.checkCancelled();
            if (p.rva <= 0 || occupiedFunctionStarts.contains(p.rva)) {
                continue;
            }
            Address addr = imageBase.add(p.rva);
            MemoryBlock blk = memory.getBlock(addr);
            if (blk == null) {
                publicsSkipped++;
                continue;
            }
            Structure vft = (p.vftable_class_id != null && !blk.isExecute()) ? types.getVftable(p.vftable_class_id) : null;
            int vlen = vft != null ? vft.getLength() : 0;
            boolean canTypeVft = false;
            if (vlen > 0) {
                Address end = addr.add(vlen - 1);
                canTypeVft = end.compareTo(blk.getEnd()) <= 0 && DataUtilities.isUndefinedRange(program, addr, end);
            }

            Symbol primary = symTab.getPrimarySymbol(addr);
            if (primary == null || primary.getSource() == SourceType.DEFAULT) {
                boolean labeled = false;
                if (p.name != null && p.name.startsWith("?")) {
                    try {
                        MicrosoftMangledContext ctx = demangler.createMangledContext(p.name, demanglerOpts, program, addr);
                        DemangledObject demObj = demangler.demangle(ctx);
                        if (demObj != null && !(demObj instanceof DemangledString && blk.isExecute())) {
                            boolean applied = demObj.applyTo(program, addr, demanglerOpts, monitor);
                            Symbol after = symTab.getPrimarySymbol(addr);
                            if (applied && after != null && after.getSource() != SourceType.DEFAULT) {
                                publicsLabeled++;
                                publicsDemangled++;
                                if (demObj instanceof DemangledString && program.getListing().getDataAt(addr) != null) {
                                    publicStringsTyped++;
                                }
                                labeled = true;
                            }
                        }
                    } catch (Exception ignored) {
                    }
                }
                if (!labeled) {
                    Namespace ns = resolveNamespace(p.namespace);
                    String name = sanitizeSymbolName(p.short_name, "pub_" + Long.toHexString(p.rva));
                    try {
                        Symbol s = symTab.createLabel(addr, name, ns, SourceType.IMPORTED);
                        s.setPrimary();
                        publicsLabeled++;
                    } catch (Exception ex) {
                        publicsSkipped++;
                    }
                }
            }

            if (canTypeVft) {
                try {
                    DataUtilities.createData(program, addr, vft, vlen, ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                    vftablesTyped++;
                } catch (Exception ignored) {
                }
            } else if (!blk.isExecute()) {
                tryTypeConstantPoolSymbol(addr, blk, p.name != null ? p.name : p.short_name);
            }
        }
    }

    private static final Pattern REAL32_POOL_PATTERN = Pattern.compile("^__real@[0-9a-fA-F]{8}$");
    private static final Pattern REAL64_POOL_PATTERN = Pattern.compile("^__real@[0-9a-fA-F]{16}$");
    private static final Pattern VEC128_POOL_PATTERN = Pattern.compile("^(?:__vmx@|__xmm@)[0-9a-fA-F]{32}$");

    private boolean tryTypeConstantPoolSymbol(Address addr, MemoryBlock blk, String rawName) {
        if (blk == null || blk.isExecute() || !blk.isInitialized() || rawName == null) {
            return false;
        }
        String name = rawName.trim();
        DataType dt;
        if (REAL32_POOL_PATTERN.matcher(name).matches()) {
            dt = FloatDataType.dataType;
        } else if (REAL64_POOL_PATTERN.matcher(name).matches()) {
            dt = DoubleDataType.dataType;
        } else if (VEC128_POOL_PATTERN.matcher(name).matches()) {
            dt = new ArrayDataType(FloatDataType.dataType, 4, 4, program.getDataTypeManager());
        } else {
            return false;
        }

        int len = dt.getLength();
        Address end = addr.add(len - 1);
        if (end.compareTo(blk.getEnd()) > 0 || !DataUtilities.isUndefinedRange(program, addr, end)) {
            return false;
        }

        SymbolIterator sit = symTab.getSymbolIterator(addr.next(), true);
        while (sit.hasNext()) {
            Symbol s = sit.next();
            if (s.getAddress().compareTo(end) > 0) {
                break;
            }
            if (s.getSource() != SourceType.DEFAULT) {
                return false;
            }
        }

        try {
            DataUtilities.createData(program, addr, dt, len, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
            publicConstantsTyped++;
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static final Pattern SAVE_REST_PATTERN =
            Pattern.compile("^__(save|rest)(gprlr|fpr|vmx)(?:_(\\d+))?$");

    /**
     * Splits multi-entry PowerPC/Xenon __save* / __rest* register-save/restore helpers
     * (whose PDB public labels point at sequential entry points sharing one trailing blr)
     * into disjoint single-entry functions and binds matching compiler-spec callfixups.
     */
    private void splitSaveRestHelpers(TaskMonitor monitor) throws Exception {
        TreeMap<Address, String> entries = new TreeMap<>();
        for (Symbol sym : symTab.getAllSymbols(true)) {
            monitor.checkCancelled();
            String name = sym.getName();
            if (!SAVE_REST_PATTERN.matcher(name).matches()) {
                continue;
            }
            Address addr = sym.getAddress();
            MemoryBlock blk = memory.getBlock(addr);
            if (blk == null || !blk.isExecute() || !blk.isInitialized()) {
                continue;
            }
            entries.putIfAbsent(addr, name);
        }
        if (entries.isEmpty()) {
            return;
        }

        Set<String> availableFixups = new HashSet<>(
                Arrays.asList(program.getCompilerSpec().getPcodeInjectLibrary().getCallFixupNames()));

        List<Map.Entry<Address, String>> ordered = new ArrayList<>(entries.entrySet());
        int n = ordered.size();
        int idx = 0;
        while (idx < n) {
            monitor.checkCancelled();
            Address firstAddr = ordered.get(idx).getKey();
            MemoryBlock blk = memory.getBlock(firstAddr);
            long blkEnd = blk.getEnd().getOffset();
            Address blrAddr = null;
            for (long off = firstAddr.getOffset(); off + 3 <= blkEnd && off - firstAddr.getOffset() < 0x1000; off += 4) {
                Address cur = firstAddr.getNewAddress(off);
                if (memory.getInt(cur) == 0x4e800020) { // blr
                    blrAddr = cur;
                    break;
                }
            }
            if (blrAddr == null) {
                idx++;
                continue;
            }
            Address groupEnd = blrAddr.add(3);
            int endIdx = idx;
            while (endIdx < n && ordered.get(endIdx).getKey().compareTo(groupEnd) <= 0
                    && blk.contains(ordered.get(endIdx).getKey())) {
                endIdx++;
            }

            // Shrink any existing multi-entry function touching [firstAddr, groupEnd] to its first instruction
            // so creating disjoint functions per entry point cannot overlap.
            for (int j = idx; j < endIdx; j++) {
                Function existing = funcMgr.getFunctionContaining(ordered.get(j).getKey());
                if (existing != null) {
                    Address ep = existing.getEntryPoint();
                    try {
                        existing.setBody(new AddressSet(ep, ep));
                    } catch (Exception ignored) {
                    }
                }
            }

            for (int j = idx; j < endIdx; j++) {
                Address entryAddr = ordered.get(j).getKey();
                String name = ordered.get(j).getValue();
                Address sliceEnd = (j + 1 < endIdx) ? ordered.get(j + 1).getKey().previous() : groupEnd;
                if (sliceEnd.compareTo(entryAddr) < 0) {
                    sliceEnd = entryAddr;
                }
                AddressSet body = new AddressSet(entryAddr, sliceEnd);
                Function fn = funcMgr.getFunctionAt(entryAddr);
                try {
                    if (fn == null) {
                        fn = funcMgr.createFunction(name, program.getGlobalNamespace(), entryAddr, body, SourceType.IMPORTED);
                    } else {
                        fn.setName(name, SourceType.IMPORTED);
                        fn.setParentNamespace(program.getGlobalNamespace());
                        fn.setBody(body);
                    }
                    String fixup = resolveSaveRestCallFixup(name, availableFixups);
                    if (fixup != null) {
                        fn.setCallFixup(fixup);
                    }
                    saveRestSplit++;
                } catch (Exception ignored) {
                }
            }

            idx = endIdx;
        }
    }

    private static String resolveSaveRestCallFixup(String name, Set<String> availableFixups) {
        Matcher m = SAVE_REST_PATTERN.matcher(name);
        if (!m.matches()) {
            return null;
        }
        String kind = m.group(1) + m.group(2);
        String reg = m.group(3) != null ? m.group(3) : "14";
        String candidate = kind + "_" + reg;
        return availableFixups.contains(candidate) ? candidate : null;
    }

    /**
     * Marks 4-byte PowerPC unconditional trap stubs (e.g. {@code twi 31, r0, imm} or {@code tw 31, ...})
     * immediately followed by {@code 0x00000000} padding as non-returning 1-instruction functions
     * without following fallthrough into padding.
     */
    private void markUnconditionalTrapStubs(TaskMonitor monitor) throws Exception {
        Listing listing = program.getListing();
        List<Function> funcs = new ArrayList<>();
        for (Function fn : funcMgr.getFunctions(true)) {
            funcs.add(fn);
        }
        for (Function fn : funcs) {
            monitor.checkCancelled();
            if (fn.isThunk()) {
                continue;
            }
            Address ep = fn.getEntryPoint();
            MemoryBlock blk = memory.getBlock(ep);
            if (blk == null || !blk.isExecute() || !blk.isInitialized()
                    || ep.add(7).compareTo(blk.getEnd()) > 0) {
                continue;
            }
            int w0 = memory.getInt(ep);
            int w1 = memory.getInt(ep.add(4));
            boolean isUncondTrap = ((w0 & 0xffe00000) == 0x0fe00000) || ((w0 & 0xffe007fe) == 0x7fe00008);
            if (!isUncondTrap || w1 != 0) {
                continue;
            }

            AddressSet singleInsn = new AddressSet(ep, ep.add(3));
            if (fn.getBody().getNumAddresses() > 4) {
                try {
                    fn.setBody(singleInsn);
                } catch (Exception ignored) {
                }
            }
            if (!fn.hasNoReturn()) {
                fn.setNoReturn(true);
            }
            if (listing.getInstructionAt(ep) == null) {
                DisassembleCommand cmd = new DisassembleCommand(ep, singleInsn, false);
                cmd.enableCodeAnalysis(false);
                cmd.applyTo(program, monitor);
            }
            Instruction ins = listing.getInstructionAt(ep);
            if (ins != null && ins.getFlowOverride() == FlowOverride.NONE) {
                ins.setFlowOverride(FlowOverride.RETURN);
            }
            trapStubsMarked++;
        }
    }

    /**
     * Disassembles all function entry points in initialized executable blocks that
     * have not been decoded yet (e.g. functions added by PDB import after initial disassembly).
     */
    private void disassembleUndecodedFunctions(TaskMonitor monitor) throws Exception {
        AddressSet execSet = new AddressSet();
        for (MemoryBlock blk : memory.getBlocks()) {
            if (blk.isExecute() && blk.isInitialized()) {
                execSet.add(blk.getStart(), blk.getEnd());
            }
        }
        if (execSet.isEmpty()) {
            return;
        }
        Listing listing = program.getListing();
        AddressSet seeds = new AddressSet();
        for (Function fn : funcMgr.getFunctions(true)) {
            monitor.checkCancelled();
            Address ep = fn.getEntryPoint();
            if (!execSet.contains(ep) || listing.getInstructionAt(ep) != null) {
                continue;
            }
            try {
                if (memory.getInt(ep) == 0) {
                    continue;
                }
            } catch (Exception e) {
                continue;
            }
            seeds.add(ep);
        }
        if (seeds.isEmpty()) {
            return;
        }
        DisassembleCommand cmd = new DisassembleCommand(seeds, execSet, true);
        cmd.enableCodeAnalysis(false);
        cmd.applyTo(program, monitor);
        functionsDisassembled = (int) seeds.getNumAddresses();
    }

    /**
     * Clears stale {@code Error | Bad Instruction} bookmarks on {@code 0x00000000} padding
     * immediately following calls to {@code NoReturn} functions or terminating trap stubs,
     * and overrides the preceding call flow so future disassembly does not fall through.
     */
    private void cleanupNoReturnFallthroughBookmarks(TaskMonitor monitor) throws Exception {
        BookmarkManager bmMgr = program.getBookmarkManager();
        Listing listing = program.getListing();
        List<Bookmark> toRemove = new ArrayList<>();

        Iterator<Bookmark> it = bmMgr.getBookmarksIterator(BookmarkType.ERROR);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Bookmark bm = it.next();
            if (!"Bad Instruction".equals(bm.getCategory())) {
                continue;
            }
            Address addr = bm.getAddress();
            MemoryBlock blk = memory.getBlock(addr);
            if (blk == null || !blk.isExecute() || !blk.isInitialized()
                    || addr.add(3).compareTo(blk.getEnd()) > 0) {
                continue;
            }
            if (memory.getInt(addr) != 0) {
                continue;
            }
            if (addr.subtract(blk.getStart()) < 4) {
                continue;
            }
            Address prevAddr = addr.subtract(4);
            Instruction prevIns = listing.getInstructionAt(prevAddr);
            if (prevIns == null) {
                continue;
            }
            if (prevIns.getFlowOverride() == FlowOverride.RETURN) {
                toRemove.add(bm);
                continue;
            }
            if (prevIns.getFlowType().isCall() && !prevIns.getFlowType().isConditional()) {
                boolean callsNoReturn = false;
                for (Reference ref : prevIns.getReferencesFrom()) {
                    if (ref.getReferenceType().isCall()) {
                        Function targetFn = funcMgr.getFunctionAt(ref.getToAddress());
                        if (targetFn != null && targetFn.hasNoReturn()) {
                            callsNoReturn = true;
                            break;
                        }
                    }
                }
                if (callsNoReturn) {
                    if (prevIns.getFlowOverride() == FlowOverride.NONE) {
                        prevIns.setFlowOverride(FlowOverride.CALL_RETURN);
                    }
                    toRemove.add(bm);
                }
            }
        }

        for (Bookmark bm : toRemove) {
            bmMgr.removeBookmark(bm);
        }
        staleBookmarksCleared = toRemove.size();
    }

    /**
     * Marks unconditional inter-function PowerPC {@code b <target>} tail branches
     * with {@link FlowOverride#CALL_RETURN} so the decompiler emits tail calls
     * instead of inlining callee or import-stub bodies across function boundaries.
     */
    private void markTailCalls(TaskMonitor monitor) throws Exception {
        Listing listing = program.getListing();
        for (Instruction ins : listing.getInstructions(true)) {
            monitor.checkCancelled();
            if (!"b".equals(ins.getMnemonicString()) || ins.getFlowOverride() != FlowOverride.NONE) {
                continue;
            }
            if (!ins.getFlowType().isJump() || ins.getFlowType().isConditional()) {
                continue;
            }
            Address target = null;
            for (Reference ref : ins.getReferencesFrom()) {
                if (ref.getReferenceType().isJump()) {
                    target = ref.getToAddress();
                    break;
                }
            }
            if (target == null) {
                continue;
            }
            Function targetFn = funcMgr.getFunctionAt(target);
            if (targetFn == null) {
                continue;
            }
            Function callerFn = funcMgr.getFunctionContaining(ins.getAddress());
            if (callerFn == null || callerFn.equals(targetFn) || callerFn.isThunk()) {
                continue;
            }
            if (callerFn.getCallFixup() != null || targetFn.getCallFixup() != null) {
                continue;
            }
            if (SAVE_REST_PATTERN.matcher(targetFn.getName()).matches()) {
                continue;
            }
            ins.setFlowOverride(FlowOverride.CALL_RETURN);
            tailCallsMarked++;
        }
    }

    private Namespace resolveNamespace(List<String> parts) {
        if (parts == null || parts.isEmpty()) {
            return program.getGlobalNamespace();
        }
        StringBuilder key = new StringBuilder();
        Namespace cur = program.getGlobalNamespace();
        for (int i = 0; i < parts.size(); i++) {
            String clean = sanitizeSymbolName(parts.get(i), "_ns");
            if (clean.isEmpty()) {
                continue;
            }
            if (key.length() > 0) {
                key.append("::");
            }
            key.append(clean);
            String fullKey = key.toString();
            Namespace cached = nsCache.get(fullKey);
            if (cached != null) {
                cur = cached;
                continue;
            }
            try {
                Namespace next;
                if (classScopedPaths.contains(fullKey)) {
                    Symbol existing = symTab.getClassSymbol(clean, cur);
                    if (existing != null && existing.getObject() instanceof Namespace n) {
                        next = n;
                    } else {
                        next = symTab.createClass(cur, clean, SourceType.IMPORTED);
                    }
                } else {
                    next = symTab.getOrCreateNameSpace(cur, clean, SourceType.IMPORTED);
                }
                nsCache.put(fullKey, next);
                cur = next;
            } catch (Exception ex) {
                // Namespace vs class name collision fallback
                try {
                    Namespace existing = symTab.getNamespace(clean, cur);
                    if (existing != null) {
                        nsCache.put(fullKey, existing);
                        cur = existing;
                    }
                } catch (Exception ignored) {
                }
            }
        }
        return cur;
    }

    private static String sanitizeSymbolName(String raw, String fallback) {
        if (raw == null || raw.isEmpty()) {
            return fallback;
        }
        String clean = SymbolUtilities.replaceInvalidChars(raw.trim(), true);
        if (clean == null || clean.isEmpty()) {
            return fallback;
        }
        return clean;
    }
}
