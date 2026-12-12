package pdbir;

import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.database.sourcemap.SourceFileIdType;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.sourcemap.SourceFileManager;
import ghidra.util.task.TaskMonitor;
import java.util.*;

/**
 * Registers source files and attaches PDB C13 address-to-line entries via Ghidra 12's SourceFileManager.
 */
public final class SourceMapImporter {

    private final Program program;
    private final IrModel.IrRoot ir;

    public int filesRegistered;
    public int linesAdded;
    public int linesSkipped;

    public SourceMapImporter(Program program, IrModel.IrRoot ir) {
        this.program = program;
        this.ir = ir;
    }

    public void importAll(TaskMonitor monitor) throws Exception {
        if (ir.source_files == null || ir.source_files.isEmpty()) {
            return;
        }

        monitor.setMessage("PDB IR: Importing source files and line mappings...");
        SourceFileManager sfm = program.getSourceFileManager();
        Map<Integer, SourceFile> fileById = new HashMap<>(ir.source_files.size() * 2);

        for (IrModel.SourceFileEntry sfe : ir.source_files) {
            monitor.checkCancelled();
            String normPath = normalizeSourcePath(sfe.path);
            if (normPath == null) {
                continue;
            }
            SourceFileIdType idType = parseIdType(sfe.checksum_type);
            byte[] idBytes = (idType == SourceFileIdType.NONE) ? null : hexToBytes(sfe.checksum_hex, idType.getByteLength());
            if (idBytes == null && idType != SourceFileIdType.NONE) {
                idType = SourceFileIdType.NONE;
            }
            try {
                SourceFile sf = (idType == SourceFileIdType.NONE)
                        ? new SourceFile(normPath)
                        : new SourceFile(normPath, idType, idBytes);
                sfm.addSourceFile(sf);
                fileById.put(sfe.id, sf);
                filesRegistered++;
            } catch (Exception ignored) {
            }
        }

        if (ir.line_entries == null || ir.line_entries.isEmpty()) {
            return;
        }

        Memory memory = program.getMemory();
        Address imageBase = program.getImageBase();
        for (long[] row : ir.line_entries) {
            monitor.checkCancelled();
            if (row == null || row.length < 4) {
                linesSkipped++;
                continue;
            }
            long rva = row[0];
            long len = row[1];
            int fileId = (int) row[2];
            int line = (int) row[3];
            if (rva <= 0 || len <= 0 || line <= 0) {
                linesSkipped++;
                continue;
            }
            SourceFile sf = fileById.get(fileId);
            if (sf == null) {
                linesSkipped++;
                continue;
            }
            Address start = imageBase.add(rva);
            MemoryBlock blk = memory.getBlock(start);
            if (blk == null || !blk.isExecute()) {
                linesSkipped++;
                continue;
            }
            long maxLen = blk.getEnd().subtract(start) + 1;
            long clampedLen = Math.min(len, maxLen);
            if (clampedLen <= 0) {
                linesSkipped++;
                continue;
            }
            try {
                sfm.addSourceMapEntry(sf, line, start, clampedLen);
                linesAdded++;
            } catch (Exception ex) {
                linesSkipped++;
            }
        }
    }

    private static String normalizeSourcePath(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String p = raw.replace('\\', '/').trim();
        if (p.isEmpty()) {
            return null;
        }
        if (!p.startsWith("/")) {
            p = "/" + p;
        }
        if (p.endsWith("/")) {
            return null;
        }
        return p;
    }

    private static SourceFileIdType parseIdType(String t) {
        if (t == null) {
            return SourceFileIdType.NONE;
        }
        return switch (t.toLowerCase(Locale.ROOT)) {
            case "md5" -> SourceFileIdType.MD5;
            case "sha1" -> SourceFileIdType.SHA1;
            case "sha256" -> SourceFileIdType.SHA256;
            default -> SourceFileIdType.NONE;
        };
    }

    private static byte[] hexToBytes(String hex, int expectedLen) {
        if (hex == null || expectedLen <= 0 || hex.length() != expectedLen * 2) {
            return null;
        }
        byte[] out = new byte[expectedLen];
        for (int i = 0; i < expectedLen; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
