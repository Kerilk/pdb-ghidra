// Switches the open program's processor language to PowerPC:BE:64:Xenon-32addr (default cspec) from the GhidraXenon extension.
//@category Symbols

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.util.DefaultLanguageService;
import java.util.HashMap;
import java.util.Map;

public class SwitchToXenon extends GhidraScript {

    private static final LanguageID XENON_LANG_ID = new LanguageID("PowerPC:BE:64:Xenon-32addr");
    private static final CompilerSpecID XENON_CSPEC_ID = new CompilerSpecID("default");

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            printerr("SwitchToXenon requires an open program.");
            return;
        }
        boolean switched = !(XENON_LANG_ID.equals(currentProgram.getLanguageID())
                && XENON_CSPEC_ID.equals(currentProgram.getCompilerSpec().getCompilerSpecID()));
        if (!switched) {
            println("SwitchToXenon: already using " + XENON_LANG_ID + " (" + XENON_CSPEC_ID + ")");
        } else {
            int clearedBlocks = clearStaleExecutableInstructions();
            if (clearedBlocks > 0) {
                println("SwitchToXenon: cleared stale pre-Xenon instructions in "
                        + clearedBlocks + " executable block(s)");
            }
            Language lang = DefaultLanguageService.getLanguageService().getLanguage(XENON_LANG_ID);
            currentProgram.setLanguage(lang, XENON_CSPEC_ID, true, monitor);
            println("SwitchToXenon: switched program to " + currentProgram.getLanguageID()
                    + " (" + currentProgram.getCompilerSpec().getCompilerSpecID() + ")");
        }
        int patched = patchXexImportStubs();
        if (patched > 0) {
            println("SwitchToXenon: patched " + patched + " XEX import stubs");
        }
        if (switched) {
            int redisassembled = disassembleExecutableFunctions();
            if (redisassembled > 0) {
                println("SwitchToXenon: cleanly re-disassembled " + redisassembled
                        + " function/entry seed(s)");
            }
        }
    }

    /**
     * Clears pre-existing instructions disassembled under a non-Xenon processor spec (which
     * truncate mid-function at VMX128 opcodes) while preserving symbols, functions, and defined data.
     */
    private int clearStaleExecutableInstructions() throws Exception {
        Listing listing = currentProgram.getListing();
        int clearedBlocks = 0;
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            monitor.checkCancelled();
            if (!blk.isExecute() || !blk.isInitialized()) {
                continue;
            }
            AddressSet blkSet = new AddressSet(blk.getStart(), blk.getEnd());
            if (!listing.getInstructions(blkSet, true).hasNext()) {
                continue;
            }
            if (!listing.getDefinedData(blkSet, true).hasNext()) {
                listing.clearCodeUnits(blk.getStart(), blk.getEnd(), false);
            } else {
                InstructionIterator it = listing.getInstructions(blkSet, true);
                Address runStart = null;
                Address runEnd = null;
                while (it.hasNext()) {
                    monitor.checkCancelled();
                    Instruction ins = it.next();
                    Address min = ins.getMinAddress();
                    Address max = ins.getMaxAddress();
                    if (runStart == null) {
                        runStart = min;
                        runEnd = max;
                    } else if (runEnd.isSuccessor(min)) {
                        runEnd = max;
                    } else {
                        listing.clearCodeUnits(runStart, runEnd, false);
                        runStart = min;
                        runEnd = max;
                    }
                }
                if (runStart != null) {
                    listing.clearCodeUnits(runStart, runEnd, false);
                }
            }
            clearedBlocks++;
        }
        return clearedBlocks;
    }

    /**
     * Re-disassembles all existing function entry points and external entry points in initialized
     * executable blocks under Xenon after import stubs have been patched.
     */
    private int disassembleExecutableFunctions() throws Exception {
        AddressSet execSet = new AddressSet();
        for (MemoryBlock blk : currentProgram.getMemory().getBlocks()) {
            if (blk.isExecute() && blk.isInitialized()) {
                execSet.add(blk.getStart(), blk.getEnd());
            }
        }
        if (execSet.isEmpty()) {
            return 0;
        }
        AddressSet seeds = new AddressSet();
        FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
        while (fi.hasNext()) {
            monitor.checkCancelled();
            Address ep = fi.next().getEntryPoint();
            if (execSet.contains(ep)) {
                seeds.add(ep);
            }
        }
        for (Address ep : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
            monitor.checkCancelled();
            if (execSet.contains(ep)) {
                seeds.add(ep);
            }
        }
        if (seeds.isEmpty()) {
            return 0;
        }
        DisassembleCommand cmd = new DisassembleCommand(seeds, execSet, true);
        cmd.enableCodeAnalysis(false);
        cmd.applyTo(currentProgram, monitor);
        return (int) seeds.getNumAddresses();
    }

    /**
     * Patches unlinked Xbox 360 XEX import descriptor stubs (0x01xxxxxx, 0x02xxxxxx, mtspr CTR,r11, bctr)
     * into executable PowerPC thunks (lis r11, ha16(iat); lwz r11, lo16(iat)(r11)) using __imp__* IAT slots.
     */
    private int patchXexImportStubs() throws Exception {
        SymbolTable symTab = currentProgram.getSymbolTable();
        Memory mem = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();

        Map<Integer, Address> iatByKey = new HashMap<>();
        for (Symbol sym : symTab.getAllSymbols(true)) {
            String name = sym.getName();
            if (!name.startsWith("__imp__")) {
                continue;
            }
            Address addr = sym.getAddress();
            MemoryBlock blk = mem.getBlock(addr);
            if (blk == null || !blk.isInitialized()) {
                continue;
            }
            int val = mem.getInt(addr);
            iatByKey.putIfAbsent(val & 0x00ffffff, addr);
        }
        if (iatByKey.isEmpty()) {
            return 0;
        }

        int patched = 0;
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isExecute() || !blk.isInitialized()) {
                continue;
            }
            long start = blk.getStart().getOffset();
            long end = blk.getEnd().getOffset();
            for (long off = start; off + 15 <= end; off += 4) {
                monitor.checkCancelled();
                Address addr = blk.getStart().getNewAddress(off);
                int w0 = mem.getInt(addr);
                if ((w0 >>> 24) != 0x01) {
                    continue;
                }
                int w1 = mem.getInt(addr.add(4));
                if ((w1 >>> 24) != 0x02 || (w0 & 0x00ffffff) != (w1 & 0x00ffffff)) {
                    continue;
                }
                if (mem.getInt(addr.add(8)) != 0x7d6903a6 || mem.getInt(addr.add(12)) != 0x4e800420) {
                    continue;
                }
                Address iatAddr = iatByKey.get(w0 & 0x00ffffff);
                if (iatAddr == null) {
                    continue;
                }
                long iat = iatAddr.getOffset();
                int lo = (int) (iat & 0xffffL);
                int hi = (int) (((iat + 0x8000L) >>> 16) & 0xffffL);
                listing.clearCodeUnits(addr, addr.add(7), false);
                mem.setInt(addr, 0x3d600000 | hi);
                mem.setInt(addr.add(4), 0x816b0000 | lo);
                patched++;
            }
        }
        return patched;
    }
}
