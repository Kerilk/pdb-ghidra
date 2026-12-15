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
    private final SourceFileManager sfm;
    private final Memory memory;
    private final Address imageBase;
    private final Map<Integer, SourceFile> fileById = new HashMap<>();
    private final Map<Integer, String> fileBasenameById = new HashMap<>();
    private long[] seenLineRvas = new long[1 << 16];
    private int seenLineRvasCount;
    private int seenLineRvasThreshold = (int) ((1 << 16) * 0.65);

    public int filesRegistered;
    public int linesAdded;
    public int linesSkipped;

    public SourceMapImporter(Program program, IrModel.IrRoot ir) {
        this.program = program;
        this.ir = ir;
        this.sfm = program.getSourceFileManager();
        this.memory = program.getMemory();
        this.imageBase = program.getImageBase();
    }

    public void importAll(TaskMonitor monitor) throws Exception {
        if (ir.source_files == null || ir.source_files.isEmpty()) {
            return;
        }

        monitor.setMessage("PDB IR: Importing source files and line mappings...");
        for (IrModel.SourceFileEntry sfe : ir.source_files) {
            monitor.checkCancelled();
            registerSourceFile(sfe);
        }

        if (ir.line_entries == null || ir.line_entries.isEmpty()) {
            return;
        }

        for (long[] row : ir.line_entries) {
            monitor.checkCancelled();
            if (row == null || row.length < 4) {
                linesSkipped++;
                continue;
            }
            importLineEntry(row[0], row[1], (int) row[2], (int) row[3]);
        }
    }

    public void registerSourceFile(IrModel.SourceFileEntry sfe) {
        if (sfe == null) {
            return;
        }
        String normPath = normalizeSourcePath(sfe.path);
        if (normPath == null) {
            return;
        }
        int slash = normPath.lastIndexOf('/');
        String base = slash >= 0 ? normPath.substring(slash + 1) : normPath;
        if (!base.isEmpty()) {
            fileBasenameById.put(sfe.id, base);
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

    public String getBasename(int fileId) {
        return fileBasenameById.get(fileId);
    }

    public void importLineEntry(long rva, long len, int fileId, int line) {
        if (rva <= 0 || len <= 0 || line <= 0) {
            linesSkipped++;
            return;
        }
        SourceFile sf = fileById.get(fileId);
        if (sf == null) {
            linesSkipped++;
            return;
        }
        Address start = imageBase.add(rva);
        MemoryBlock blk = memory.getBlock(start);
        if (blk == null || !blk.isExecute()) {
            linesSkipped++;
            return;
        }
        long maxLen = blk.getEnd().subtract(start) + 1;
        long clampedLen = Math.min(len, maxLen);
        if (clampedLen <= 0) {
            linesSkipped++;
            return;
        }
        // Ghidra's SourceFileManagerDB.addSourceMapEntry scans all prior records at the
        // same start address backward, causing O(K^2) DB reads on ICF-folded lines.
        if (!addSeenLineRva(rva)) {
            linesSkipped++;
            return;
        }
        try {
            sfm.addSourceMapEntry(sf, line, start, clampedLen);
            linesAdded++;
        } catch (Exception ex) {
            linesSkipped++;
        }
    }

    private boolean addSeenLineRva(long rva) {
        if (seenLineRvasCount >= seenLineRvasThreshold) {
            rehashSeenLineRvas();
        }
        long[] table = seenLineRvas;
        int mask = table.length - 1;
        long h = rva * 0x9E3779B97F4A7C15L;
        int idx = (int) (h ^ (h >>> 32)) & mask;
        while (true) {
            long cur = table[idx];
            if (cur == 0L) {
                table[idx] = rva;
                seenLineRvasCount++;
                return true;
            }
            if (cur == rva) {
                return false;
            }
            idx = (idx + 1) & mask;
        }
    }

    private void rehashSeenLineRvas() {
        long[] old = seenLineRvas;
        int newCap = old.length << 1;
        long[] next = new long[newCap];
        int mask = newCap - 1;
        for (long cur : old) {
            if (cur == 0L) {
                continue;
            }
            long h = cur * 0x9E3779B97F4A7C15L;
            int idx = (int) (h ^ (h >>> 32)) & mask;
            while (next[idx] != 0L) {
                idx = (idx + 1) & mask;
            }
            next[idx] = cur;
        }
        seenLineRvas = next;
        seenLineRvasThreshold = (int) (newCap * 0.65);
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
