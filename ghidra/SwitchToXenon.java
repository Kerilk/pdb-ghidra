// Switches the open program's processor language to PowerPC:BE:64:Xenon-32addr (default cspec) from the GhidraXenon extension.
//@category Symbols

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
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
        if (XENON_LANG_ID.equals(currentProgram.getLanguageID())
                && XENON_CSPEC_ID.equals(currentProgram.getCompilerSpec().getCompilerSpecID())) {
            println("SwitchToXenon: already using " + XENON_LANG_ID + " (" + XENON_CSPEC_ID + ")");
        } else {
            Language lang = DefaultLanguageService.getLanguageService().getLanguage(XENON_LANG_ID);
            currentProgram.setLanguage(lang, XENON_CSPEC_ID, true, monitor);
            println("SwitchToXenon: switched program to " + currentProgram.getLanguageID()
                    + " (" + currentProgram.getCompilerSpec().getCompilerSpecID() + ")");
        }
        int patched = patchXexImportStubs();
        if (patched > 0) {
            println("SwitchToXenon: patched " + patched + " XEX import stubs");
        }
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
