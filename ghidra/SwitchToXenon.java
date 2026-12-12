// Switches the open program's processor language to PowerPC:BE:64:Xenon-32addr (default cspec) from the GhidraXenon extension.
//@category Symbols

import ghidra.app.script.GhidraScript;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;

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
            return;
        }
        Language lang = DefaultLanguageService.getLanguageService().getLanguage(XENON_LANG_ID);
        currentProgram.setLanguage(lang, XENON_CSPEC_ID, true, monitor);
        println("SwitchToXenon: switched program to " + currentProgram.getLanguageID()
                + " (" + currentProgram.getCompilerSpec().getCompilerSpecID() + ")");
    }
}
