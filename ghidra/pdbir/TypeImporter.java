package pdbir;

import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import java.util.*;

/**
 * Two-pass DataTypeManager importer:
 * Pass 1 creates fixed-size shells for enums, composites, and vftables (breaking pointer cycles).
 * Pass 2 populates fields (packing disabled, explicit offsets), big-endian/little-endian bitfields,
 * hybrid-flattened anonymous structs, vftables, function signatures, and typedefs.
 */
public final class TypeImporter {

    public enum FileGroupingMode {
        AUTO,
        ENABLED,
        DISABLED
    }

    private final Program program;
    private final DataTypeManager dtm;
    private final IrModel.IrRoot ir;
    private final boolean flattenAnonymousStructs;
    private final boolean groupByFile;
    private final int pointerSize;
    private final CategoryPath rootCat;

    private final Map<Integer, IrModel.TypeDef> defById = new HashMap<>();
    private final Map<Integer, DataType> resolved = new HashMap<>();
    private final Map<Integer, Structure> vftables = new HashMap<>();
    private final Set<Integer> resolving = new HashSet<>();
    private final Set<Integer> populatedComposites = new HashSet<>();
    private final Set<Integer> populatingComposites = new HashSet<>();
    private final Set<String> usedAnonNames = new HashSet<>();
    private final List<Composite> synthesizedComposites = new ArrayList<>();
    private final Map<CategoryPath, List<IrModel.ConstantEntry>> pendingConstantsByCat = new LinkedHashMap<>();

    public int enumsCreated;
    public int structsCreated;
    public int unionsCreated;
    public int anonUnionsSynthesized;
    public int unionsPadded;
    public int vftablesCreated;
    public int typedefsCreated;
    public int constantsImported;
    public int typesWithSource;
    public int compositesAligned;
    public int structsPacked;
    public int fieldsPlaced;
    public int fieldsFlattened;
    public int fieldsSkipped;
    public int bitfieldsPlaced;
    public int bitfieldsFailed;

    public TypeImporter(Program program, IrModel.IrRoot ir, boolean flattenAnonymousStructs) {
        this(program, ir, flattenAnonymousStructs, FileGroupingMode.AUTO);
    }

    public TypeImporter(Program program, IrModel.IrRoot ir, boolean flattenAnonymousStructs, FileGroupingMode fileGroupingMode) {
        this.program = program;
        this.dtm = program.getDataTypeManager();
        this.ir = ir;
        this.flattenAnonymousStructs = flattenAnonymousStructs;
        boolean hasIpiSources = ir.metadata != null && ir.metadata.has_ipi_type_sources;
        this.groupByFile = switch (fileGroupingMode) {
            case ENABLED -> true;
            case DISABLED -> false;
            case AUTO -> hasIpiSources;
        };
        this.pointerSize = (ir.metadata != null && ir.metadata.pointer_size > 0)
                ? ir.metadata.pointer_size
                : program.getDefaultPointerSize();
        this.rootCat = new CategoryPath("/PDB");
    }

    public boolean isGroupByFile() {
        return groupByFile;
    }

    public IrModel.TypeDef getTypeDef(Integer id) {
        return id == null ? null : defById.get(id);
    }

    public void importAll(TaskMonitor monitor) throws Exception {
        importTypesAndVftables(monitor);

        monitor.setMessage("PDB IR: Pass 3 - creating typedefs...");
        if (ir.typedefs != null) {
            for (IrModel.TypedefEntry te : ir.typedefs) {
                monitor.checkCancelled();
                importTypedef(te);
            }
        }

        monitor.setMessage("PDB IR: Pass 3.5 - importing integer constants...");
        if (ir.constants != null) {
            for (IrModel.ConstantEntry c : ir.constants) {
                monitor.checkCancelled();
                addConstant(c);
            }
        }
        finishConstants(monitor);
    }

    public void importTypesAndVftables(TaskMonitor monitor) throws Exception {
        defById.clear();
        if (ir.types != null) {
            for (IrModel.TypeDef td : ir.types) {
                defById.put(td.id, td);
            }
        }

        monitor.setMessage("PDB IR: Pass 1 - creating type shells...");
        pass1Shells(monitor);

        monitor.setMessage("PDB IR: Pass 2 - populating composites and vftables...");
        pass2Populate(monitor);

        monitor.setMessage("PDB IR: Pass 2.5 - inferring alignments and safe struct packing...");
        pass25AlignAndPack(monitor);

        synthesizedComposites.clear();
        populatedComposites.clear();
        populatingComposites.clear();
    }

    public DataType resolve(Integer typeId) {
        if (typeId == null || typeId == 0) {
            return DataType.DEFAULT;
        }
        DataType cached = resolved.get(typeId);
        if (cached != null) {
            return cached;
        }
        IrModel.TypeDef def = defById.get(typeId);
        if (def == null) {
            return DataType.DEFAULT;
        }
        if (resolving.contains(typeId)) {
            return PointerDataType.getPointer(DataType.DEFAULT, dtm);
        }
        resolving.add(typeId);
        try {
            DataType dt = buildLazyType(def);
            if (dt != null) {
                resolved.put(typeId, dt);
                return dt;
            }
            return DataType.DEFAULT;
        } finally {
            resolving.remove(typeId);
        }
    }

    public Structure getVftable(Integer classTypeId) {
        return classTypeId == null ? null : vftables.get(classTypeId);
    }

    private void pass1Shells(TaskMonitor monitor) throws Exception {
        if (ir.types == null) {
            return;
        }
        for (IrModel.TypeDef td : ir.types) {
            monitor.checkCancelled();
            if ("primitive".equals(td.kind)) {
                DataType prim = resolvePrimitive(td);
                resolved.put(td.id, prim);
            } else if ("enum".equals(td.kind)) {
                createEnumShell(td);
            } else if ("union".equals(td.kind)) {
                createUnionShell(td);
            } else if (isStructKind(td.kind)) {
                createStructShell(td);
            }
        }
    }

    private DataType resolvePrimitive(IrModel.TypeDef td) {
        String p = td.primitive == null ? "" : td.primitive;
        DataType base;
        switch (p) {
            case "void":
            case "none":
                base = VoidDataType.dataType;
                break;
            case "int8":
            case "signed_char":
            case "narrow_char":
                base = CharDataType.dataType;
                break;
            case "uint8":
            case "unsigned_char":
            case "char8":
                base = UnsignedCharDataType.dataType;
                break;
            case "bool8":
                base = BooleanDataType.dataType;
                break;
            case "short":
            case "int16_short":
                base = ShortDataType.dataType;
                break;
            case "ushort":
            case "uint16_short":
            case "bool16":
                base = UnsignedShortDataType.dataType;
                break;
            case "wide_char":
            case "char16":
                base = WideChar16DataType.dataType;
                break;
            case "char32":
                base = WideChar32DataType.dataType;
                break;
            case "int32":
            case "long":
                base = IntegerDataType.dataType;
                break;
            case "uint32":
            case "ulong":
            case "hresult":
            case "bool32":
                base = UnsignedIntegerDataType.dataType;
                break;
            case "quad":
            case "int64":
                base = LongLongDataType.dataType;
                break;
            case "uquad":
            case "uint64":
            case "bool64":
                base = UnsignedLongLongDataType.dataType;
                break;
            case "int128":
            case "oct":
                base = SignedByteDataType.dataType.getLength() == 1 ? AbstractIntegerDataType.getSignedDataType(16, dtm) : Undefined.getUndefinedDataType(16);
                break;
            case "uint128":
            case "uoct":
                base = AbstractIntegerDataType.getUnsignedDataType(16, dtm);
                break;
            case "float32":
            case "float32_pp":
                base = FloatDataType.dataType;
                break;
            case "float64":
                base = DoubleDataType.dataType;
                break;
            default:
                int sz = td.size > 0 ? td.size : 4;
                base = Undefined.getUndefinedDataType(sz);
                break;
        }
        if (td.pointer) {
            return new PointerDataType(base, pointerSize, dtm);
        }
        return base;
    }

    private void createEnumShell(IrModel.TypeDef td) {
        int byteSize = 4;
        if (td.target_id != null) {
            DataType under = resolve(td.target_id);
            int ulen = under.getLength();
            if (ulen == 1 || ulen == 2 || ulen == 4 || ulen == 8) {
                byteSize = ulen;
            }
        }
        CategoryPath cat = categoryFor(td.namespace, td.source_file);
        String name = safeDataTypeName(td.short_name, "_anon_enum_0x" + Integer.toHexString(td.id));
        EnumDataType edt = new EnumDataType(cat, name, byteSize, dtm);
        if (td.enumerators != null) {
            Set<String> seenNames = new HashSet<>();
            for (IrModel.EnumeratorEntry e : td.enumerators) {
                if (e.name == null || e.name.isEmpty()) {
                    continue;
                }
                String ename = sanitizeComponentName(e.name);
                if (!seenNames.add(ename)) {
                    ename = ename + "_0x" + Long.toHexString(e.value);
                }
                try {
                    edt.add(ename, e.value);
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
        DataType added = dtm.addDataType(edt, DataTypeConflictHandler.REPLACE_HANDLER);
        applyTypeSourceMetadata(added, td);
        resolved.put(td.id, added);
        enumsCreated++;
    }

    private void createUnionShell(IrModel.TypeDef td) {
        CategoryPath cat = categoryFor(td.namespace, td.source_file);
        String name = safeDataTypeName(td.short_name, "_anon_union_0x" + Integer.toHexString(td.id));
        UnionDataType udt = new UnionDataType(cat, name, dtm);
        udt.setPackingEnabled(false);
        DataType added = dtm.addDataType(udt, DataTypeConflictHandler.REPLACE_HANDLER);
        applyTypeSourceMetadata(added, td);
        resolved.put(td.id, added);
        unionsCreated++;
    }

    private void createStructShell(IrModel.TypeDef td) {
        CategoryPath cat = categoryFor(td.namespace, td.source_file);
        String name = safeDataTypeName(td.short_name, "_anon_struct_0x" + Integer.toHexString(td.id));
        int sz = Math.max(0, td.size);
        StructureDataType sdt = new StructureDataType(cat, name, sz, dtm);
        sdt.setPackingEnabled(false);
        DataType added = dtm.addDataType(sdt, DataTypeConflictHandler.REPLACE_HANDLER);
        applyTypeSourceMetadata(added, td);
        resolved.put(td.id, added);
        structsCreated++;

        if (td.vftable_slots != null && !td.vftable_slots.isEmpty()) {
            NavigableMap<Integer, MergedVftableSlot> mergedSlots = computeMergedVftableSlots(td);
            int maxEnd = mergedSlots.isEmpty() ? pointerSize : Math.max(pointerSize, mergedSlots.lastKey() + pointerSize);
            StructureDataType vft = new StructureDataType(cat, name + "__vftable", maxEnd, dtm);
            vft.setPackingEnabled(false);
            Structure addedVft = (Structure) dtm.addDataType(vft, DataTypeConflictHandler.REPLACE_HANDLER);
            vftables.put(td.id, addedVft);
            vftablesCreated++;
        }
    }

    private void pass2Populate(TaskMonitor monitor) throws Exception {
        if (ir.types == null) {
            return;
        }
        // Populate unions first (recursively via ensureCompositePopulated for nested union/array chains)
        // so ArrayDataType counts always see final Union lengths.
        for (IrModel.TypeDef td : ir.types) {
            monitor.checkCancelled();
            if ("union".equals(td.kind)) {
                ensureCompositePopulated(td.id);
            }
        }
        for (IrModel.TypeDef td : ir.types) {
            monitor.checkCancelled();
            if (isStructKind(td.kind)) {
                ensureCompositePopulated(td.id);
            }
        }
        for (IrModel.TypeDef td : ir.types) {
            monitor.checkCancelled();
            if (td.vftable_slots != null && !td.vftable_slots.isEmpty()) {
                populateVftable(td);
            }
        }
    }

    private void ensureCompositePopulated(int id) {
        if (populatedComposites.contains(id) || populatingComposites.contains(id)) {
            return;
        }
        IrModel.TypeDef td = defById.get(id);
        if (td == null) {
            return;
        }
        populatingComposites.add(id);
        try {
            if ("union".equals(td.kind)) {
                populateUnion(td);
            } else if (isStructKind(td.kind)) {
                populateStruct(td);
            }
            populatedComposites.add(id);
        } finally {
            populatingComposites.remove(id);
        }
    }

    private void populateUnion(IrModel.TypeDef td) {
        DataType raw = resolved.get(td.id);
        if (!(raw instanceof Union union)) {
            return;
        }
        if (td.fields != null && !td.fields.isEmpty()) {
            List<ResolvedMember> bfMembers = new ArrayList<>();
            Set<String> usedNames = new HashSet<>();
            for (IrModel.FieldEntry f : td.fields) {
                String fname = sanitizeFieldName(f.name, "field_0x" + Integer.toHexString(f.offset));
                if (!usedNames.add(fname)) {
                    fname = fname + "_0x" + Integer.toHexString(f.offset);
                    usedNames.add(fname);
                }
                if (f.bitfield != null) {
                    DataType baseDt = sanitizeBitfieldBase(resolve(f.bitfield.base_type_id));
                    int bw = baseDt.getLength();
                    if (bw > 0 && f.offset >= 0 && f.bitfield.bit_size > 0
                            && f.bitfield.bit_offset >= 0 && f.bitfield.bit_offset + f.bitfield.bit_size <= bw * 8) {
                        bfMembers.add(new ResolvedMember(
                                f.offset, bw, fname, null, baseDt, true, f.bitfield.bit_offset, f.bitfield.bit_size));
                    } else {
                        bitfieldsFailed++;
                    }
                    continue;
                }
                if (isZeroSizedField(f.type_id)) {
                    fieldsSkipped++;
                    continue;
                }
                DataType fdt = sanitizeMemberDataType(resolve(f.type_id));
                int len = fdt.getLength() > 0 ? fdt.getLength() : 1;
                try {
                    union.add(fdt, len, fname, null);
                    fieldsPlaced++;
                } catch (Exception ex) {
                    fieldsSkipped++;
                }
            }

            if (!bfMembers.isEmpty()) {
                List<List<ResolvedMember>> bfBranches = new ArrayList<>();
                for (ResolvedMember m : bfMembers) {
                    boolean placed = false;
                    for (List<ResolvedMember> branch : bfBranches) {
                        if (!conflictsWithBranch(m, branch)) {
                            branch.add(m);
                            placed = true;
                            break;
                        }
                    }
                    if (!placed) {
                        List<ResolvedMember> nb = new ArrayList<>();
                        nb.add(m);
                        bfBranches.add(nb);
                    }
                }
                int bIdx = 0;
                for (List<ResolvedMember> branch : bfBranches) {
                    int wrapSize = 0;
                    for (ResolvedMember m : branch) {
                        wrapSize = Math.max(wrapSize, m.endOffset);
                    }
                    if (wrapSize <= 0) {
                        bIdx++;
                        continue;
                    }
                    String wrapName = sanitizeComponentName(union.getName() + "__bf" + (bIdx == 0 ? "" : "_" + bIdx));
                    StructureDataType bfWrap = new StructureDataType(union.getCategoryPath(), wrapName, wrapSize, dtm);
                    bfWrap.setPackingEnabled(false);
                    for (ResolvedMember m : branch) {
                        placeMemberDirectly(bfWrap, m, 0);
                    }
                    DataType addedWrap = dtm.addDataType(bfWrap, DataTypeConflictHandler.REPLACE_HANDLER);
                    if (addedWrap instanceof Composite comp) {
                        synthesizedComposites.add(comp);
                    }
                    String fieldName = (branch.size() == 1)
                            ? branch.get(0).name
                            : (bIdx == 0 ? "_bits" : "_bits_" + bIdx);
                    try {
                        union.add(addedWrap, wrapSize, fieldName, null);
                    } catch (Exception ignored) {
                    }
                    bIdx++;
                }
            }
        }
        if (td.size > 0 && union.getLength() < td.size) {
            try {
                DataType pad = new ArrayDataType(Undefined1DataType.dataType, td.size, 1, dtm);
                union.add(pad, td.size, "_pad_" + td.size, "PDB union size padding");
                unionsPadded++;
            } catch (Exception ignored) {
            }
        }
    }

    private static final class ResolvedMember {
        final int offset;
        final int endOffset;
        final String name;
        final String comment;
        final DataType dataType;
        final int byteWidth;
        final boolean isBitfield;
        final int bitOffset;
        final int bitSize;

        ResolvedMember(int offset, int byteWidth, String name, String comment,
                DataType dataType, boolean isBitfield, int bitOffset, int bitSize) {
            this.offset = offset;
            this.endOffset = offset + byteWidth;
            this.byteWidth = byteWidth;
            this.name = name;
            this.comment = comment;
            this.dataType = dataType;
            this.isBitfield = isBitfield;
            this.bitOffset = bitOffset;
            this.bitSize = bitSize;
        }
    }

    private void populateStruct(IrModel.TypeDef td) {
        DataType raw = resolved.get(td.id);
        if (!(raw instanceof Structure struct)) {
            return;
        }
        if (td.size <= 0) {
            return;
        }

        List<FlattenedMember> expandedFields = new ArrayList<>();
        if (td.fields != null) {
            expandFields(td.fields, 0, expandedFields, new HashSet<>(), new HashSet<>());
        }

        int structLen = struct.getLength();
        List<ResolvedMember> members = new ArrayList<>(expandedFields.size());
        for (FlattenedMember fm : expandedFields) {
            if (fm.bitfield != null) {
                IrModel.BitfieldInfo bf = fm.bitfield;
                DataType baseDt = sanitizeBitfieldBase(resolve(bf.base_type_id));
                int bw = baseDt.getLength();
                if (bw <= 0 || bf.bit_size <= 0 || bf.bit_offset < 0
                        || fm.offset < 0 || fm.offset + bw > structLen
                        || bf.bit_offset + bf.bit_size > bw * 8) {
                    bitfieldsFailed++;
                    continue;
                }
                members.add(new ResolvedMember(fm.offset, bw, fm.name, fm.comment, baseDt, true, bf.bit_offset, bf.bit_size));
            } else {
                if (isZeroSizedField(fm.type_id)) {
                    fieldsSkipped++;
                    continue;
                }
                DataType fdt = sanitizeMemberDataType(resolve(fm.type_id));
                int len = fdt.getLength();
                if (len <= 0 || fm.offset < 0 || fm.offset + len > structLen) {
                    fieldsSkipped++;
                    continue;
                }
                members.add(new ResolvedMember(fm.offset, len, fm.name, fm.comment, fdt, false, 0, 0));
            }
        }

        // 1. Place non-overlapping direct base classes
        List<int[]> baseSpans = new ArrayList<>();
        if (td.bases != null) {
            int baseIdx = 0;
            for (IrModel.BaseEntry b : td.bases) {
                if (b.virtual) {
                    baseIdx++;
                    continue;
                }
                IrModel.TypeDef baseDef = defById.get(b.type_id);
                DataType baseDt = sanitizeMemberDataType(resolve(b.type_id));
                int blen = baseDt.getLength();
                int bStart = b.offset;
                int bEnd = bStart + blen;
                if (blen <= 0 || bStart < 0 || bEnd > structLen) {
                    fieldsSkipped++;
                    baseIdx++;
                    continue;
                }
                boolean conflicts = false;
                for (ResolvedMember m : members) {
                    if (m.offset < bEnd && m.endOffset > bStart) {
                        conflicts = true;
                        break;
                    }
                }
                if (conflicts) {
                    fieldsSkipped++;
                    baseIdx++;
                    continue;
                }
                String bname = (baseDef != null && baseDef.short_name != null && !baseDef.short_name.isEmpty())
                        ? "base_" + sanitizeFieldName(baseDef.short_name, "b" + baseIdx)
                        : "base_" + baseIdx;
                try {
                    struct.replaceAtOffset(bStart, baseDt, blen, bname, "base class");
                    baseSpans.add(new int[]{bStart, bEnd});
                    fieldsPlaced++;
                } catch (Exception ex) {
                    fieldsSkipped++;
                }
                baseIdx++;
            }
        }

        // 2. Place __vftable pointer if this class introduces a vptr not covered by a base or member
        Structure vft = vftables.get(td.id);
        if (vft != null && td.vftable_offset != null) {
            int voff = td.vftable_offset;
            int vend = voff + pointerSize;
            if (voff >= 0 && vend <= structLen && !overlapsSpans(voff, vend, baseSpans)) {
                boolean hitsMember = false;
                for (ResolvedMember m : members) {
                    if (m.offset < vend && m.endOffset > voff) {
                        hitsMember = true;
                        break;
                    }
                }
                if (!hitsMember) {
                    try {
                        PointerDataType vptr = new PointerDataType(vft, pointerSize, dtm);
                        struct.replaceAtOffset(voff, vptr, pointerSize, "__vftable", "virtual method table pointer");
                        fieldsPlaced++;
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        if (members.isEmpty()) {
            return;
        }

        // 3. Group resolved members into connected overlapping byte intervals
        members.sort(Comparator.comparingInt((ResolvedMember m) -> m.offset)
                .thenComparingInt(m -> -m.endOffset));

        CategoryPath cat = struct.getCategoryPath();
        int idx = 0;
        while (idx < members.size()) {
            int clusterStart = members.get(idx).offset;
            int clusterEnd = members.get(idx).endOffset;
            int endIdx = idx + 1;
            while (endIdx < members.size() && members.get(endIdx).offset < clusterEnd) {
                if (members.get(endIdx).endOffset > clusterEnd) {
                    clusterEnd = members.get(endIdx).endOffset;
                }
                endIdx++;
            }

            List<ResolvedMember> cluster = members.subList(idx, endIdx);
            if (isConflictFreeCluster(cluster)) {
                for (ResolvedMember m : cluster) {
                    placeMemberDirectly(struct, m, 0);
                }
            } else {
                placeOverlappingClusterAsUnion(struct, cat, clusterStart, clusterEnd, cluster);
            }
            idx = endIdx;
        }
    }

    private static boolean overlapsSpans(int start, int end, List<int[]> spans) {
        for (int[] sp : spans) {
            if (sp[0] < end && sp[1] > start) {
                return true;
            }
        }
        return false;
    }

    private static boolean isConflictFreeCluster(List<ResolvedMember> cluster) {
        if (cluster.size() <= 1) {
            return true;
        }
        for (ResolvedMember m : cluster) {
            if (!m.isBitfield) {
                return false;
            }
        }
        for (int i = 0; i < cluster.size(); i++) {
            ResolvedMember a = cluster.get(i);
            int aBitStart = a.offset * 8 + a.bitOffset;
            int aBitEnd = aBitStart + a.bitSize;
            for (int j = i + 1; j < cluster.size(); j++) {
                ResolvedMember b = cluster.get(j);
                int bBitStart = b.offset * 8 + b.bitOffset;
                int bBitEnd = bBitStart + b.bitSize;
                if (aBitStart < bBitEnd && bBitStart < aBitEnd) {
                    return false;
                }
            }
        }
        return true;
    }

    private void placeMemberDirectly(Structure target, ResolvedMember m, int baseOffset) {
        int relOffset = m.offset - baseOffset;
        if (m.isBitfield) {
            try {
                target.insertBitFieldAt(relOffset, m.byteWidth, m.bitOffset, m.dataType, m.bitSize, m.name, m.comment);
                bitfieldsPlaced++;
            } catch (Exception ex) {
                bitfieldsFailed++;
            }
        } else {
            try {
                target.replaceAtOffset(relOffset, m.dataType, m.byteWidth, m.name, m.comment);
                fieldsPlaced++;
            } catch (Exception ex) {
                fieldsSkipped++;
            }
        }
    }

    private void placeOverlappingClusterAsUnion(
            Structure parent,
            CategoryPath cat,
            int clusterStart,
            int clusterEnd,
            List<ResolvedMember> cluster) {
        int clusterSize = clusterEnd - clusterStart;
        List<List<ResolvedMember>> branches = new ArrayList<>();
        for (ResolvedMember m : cluster) {
            boolean placed = false;
            for (List<ResolvedMember> branch : branches) {
                if (!conflictsWithBranch(m, branch)) {
                    branch.add(m);
                    placed = true;
                    break;
                }
            }
            if (!placed) {
                List<ResolvedMember> nb = new ArrayList<>();
                nb.add(m);
                branches.add(nb);
            }
        }

        String unionName = sanitizeComponentName(parent.getName() + "__u_0x" + Integer.toHexString(clusterStart));
        UnionDataType udt = new UnionDataType(cat, unionName, dtm);
        udt.setPackingEnabled(false);

        int bIdx = 0;
        for (List<ResolvedMember> branch : branches) {
            if (branch.size() == 1 && !branch.get(0).isBitfield && branch.get(0).offset == clusterStart) {
                ResolvedMember m = branch.get(0);
                try {
                    udt.add(m.dataType, m.byteWidth, m.name, m.comment);
                    fieldsPlaced++;
                } catch (Exception ex) {
                    fieldsSkipped++;
                }
            } else {
                String subName = unionName + "_s" + bIdx;
                StructureDataType sub = new StructureDataType(cat, subName, clusterSize, dtm);
                sub.setPackingEnabled(false);
                for (ResolvedMember m : branch) {
                    placeMemberDirectly(sub, m, clusterStart);
                }
                DataType addedSub = dtm.addDataType(sub, DataTypeConflictHandler.REPLACE_HANDLER);
                if (addedSub instanceof Composite comp) {
                    synthesizedComposites.add(comp);
                }
                String branchFieldName = (branch.size() == 1) ? branch.get(0).name : ("variant_" + bIdx);
                try {
                    udt.add(addedSub, clusterSize, branchFieldName, null);
                } catch (Exception ignored) {
                }
            }
            bIdx++;
        }

        if (udt.getLength() < clusterSize) {
            try {
                DataType pad = new ArrayDataType(Undefined1DataType.dataType, clusterSize, 1, dtm);
                udt.add(pad, clusterSize, "_pad_" + clusterSize, null);
            } catch (Exception ignored) {
            }
        }

        DataType addedUnion = dtm.addDataType(udt, DataTypeConflictHandler.REPLACE_HANDLER);
        if (addedUnion instanceof Composite comp) {
            synthesizedComposites.add(comp);
        }
        try {
            parent.replaceAtOffset(
                    clusterStart, addedUnion, clusterSize,
                    "_u_0x" + Integer.toHexString(clusterStart),
                    "synthesized anonymous union");
            anonUnionsSynthesized++;
        } catch (Exception ex) {
            fieldsSkipped++;
        }
    }

    private static boolean conflictsWithBranch(ResolvedMember candidate, List<ResolvedMember> branch) {
        for (ResolvedMember existing : branch) {
            if (candidate.isBitfield && existing.isBitfield) {
                int cStart = candidate.offset * 8 + candidate.bitOffset;
                int cEnd = cStart + candidate.bitSize;
                int eStart = existing.offset * 8 + existing.bitOffset;
                int eEnd = eStart + existing.bitSize;
                if (cStart < eEnd && eStart < cEnd) {
                    return true;
                }
            } else if (candidate.offset < existing.endOffset && existing.offset < candidate.endOffset) {
                return true;
            }
        }
        return false;
    }

    private static final class FlattenedMember {
        final int offset;
        final String name;
        final String comment;
        final Integer type_id;
        final IrModel.BitfieldInfo bitfield;

        FlattenedMember(int offset, String name, String comment, Integer type_id, IrModel.BitfieldInfo bitfield) {
            this.offset = offset;
            this.name = name;
            this.comment = comment;
            this.type_id = type_id;
            this.bitfield = bitfield;
        }
    }

    private void expandFields(
            List<IrModel.FieldEntry> src,
            int baseOffset,
            List<FlattenedMember> out,
            Set<Integer> seenIds,
            Set<String> usedNames) {
        for (IrModel.FieldEntry f : src) {
            if (flattenAnonymousStructs && f.bitfield == null && f.type_id != null && !seenIds.contains(f.type_id)) {
                IrModel.TypeDef sub = defById.get(f.type_id);
                if (sub != null && sub.anonymous
                        && isStructKind(sub.kind)
                        && sub.fields != null && !sub.fields.isEmpty()
                        && (sub.bases == null || sub.bases.isEmpty())
                        && hasNoInternalOverlap(sub.fields)) {
                    seenIds.add(f.type_id);
                    expandFields(sub.fields, baseOffset + f.offset, out, seenIds, usedNames);
                    seenIds.remove(f.type_id);
                    fieldsFlattened++;
                    continue;
                }
            }
            int absOffset = baseOffset + f.offset;
            String fname = sanitizeFieldName(f.name, "field_0x" + Integer.toHexString(absOffset));
            if (!usedNames.add(fname)) {
                fname = fname + "_0x" + Integer.toHexString(absOffset);
                usedNames.add(fname);
            }
            out.add(new FlattenedMember(absOffset, fname, null, f.type_id, f.bitfield));
        }
    }

    private boolean hasNoInternalOverlap(List<IrModel.FieldEntry> fields) {
        Set<Integer> scalarOffsets = new HashSet<>();
        for (IrModel.FieldEntry f : fields) {
            if (f.bitfield == null && !scalarOffsets.add(f.offset)) {
                return false;
            }
        }
        return true;
    }

    private static final class MergedVftableSlot {
        final IrModel.VftableSlot slot;
        final int ownerId;
        final String ownerName;

        MergedVftableSlot(IrModel.VftableSlot slot, int ownerId, String ownerName) {
            this.slot = slot;
            this.ownerId = ownerId;
            this.ownerName = ownerName;
        }
    }

    private NavigableMap<Integer, MergedVftableSlot> computeMergedVftableSlots(IrModel.TypeDef td) {
        List<IrModel.TypeDef> chain = new ArrayList<>();
        Set<Integer> seen = new HashSet<>();
        IrModel.TypeDef cur = td;
        while (cur != null && seen.add(cur.id)) {
            chain.add(cur);
            cur = findPrimaryBaseDef(cur);
        }

        NavigableMap<Integer, MergedVftableSlot> merged = new TreeMap<>();
        for (int i = chain.size() - 1; i >= 0; i--) {
            IrModel.TypeDef anc = chain.get(i);
            if (anc.vftable_slots == null) {
                continue;
            }
            String ownerName = (anc.name != null && !anc.name.isEmpty()) ? anc.name : anc.short_name;
            for (IrModel.VftableSlot slot : anc.vftable_slots) {
                if (slot != null && slot.offset >= 0) {
                    merged.put(slot.offset, new MergedVftableSlot(slot, anc.id, ownerName));
                }
            }
        }
        return merged;
    }

    private IrModel.TypeDef findPrimaryBaseDef(IrModel.TypeDef cur) {
        if (cur.bases != null) {
            if (cur.vftable_parent_id != null) {
                for (IrModel.BaseEntry b : cur.bases) {
                    if (!b.virtual && b.offset == 0 && b.type_id == cur.vftable_parent_id) {
                        IrModel.TypeDef cand = defById.get(b.type_id);
                        if (cand != null) {
                            return cand;
                        }
                    }
                }
            }
            for (IrModel.BaseEntry b : cur.bases) {
                if (!b.virtual && b.offset == 0) {
                    IrModel.TypeDef cand = defById.get(b.type_id);
                    if (cand != null && ((cand.vftable_slots != null && !cand.vftable_slots.isEmpty())
                            || cand.vftable_parent_id != null)) {
                        return cand;
                    }
                }
            }
            for (IrModel.BaseEntry b : cur.bases) {
                if (!b.virtual && b.offset == 0) {
                    IrModel.TypeDef cand = defById.get(b.type_id);
                    if (cand != null) {
                        return cand;
                    }
                }
            }
        }
        return cur.vftable_parent_id != null ? defById.get(cur.vftable_parent_id) : null;
    }

    private void populateVftable(IrModel.TypeDef td) {
        Structure vft = vftables.get(td.id);
        if (vft == null) {
            return;
        }
        NavigableMap<Integer, MergedVftableSlot> mergedSlots = computeMergedVftableSlots(td);
        Set<String> usedNames = new HashSet<>();
        for (MergedVftableSlot ms : mergedSlots.values()) {
            IrModel.VftableSlot slot = ms.slot;
            if (slot.offset < 0 || slot.offset + pointerSize > vft.getLength()) {
                continue;
            }
            DataType fnType = resolve(slot.type_id);
            DataType slotPtr = new PointerDataType(fnType, pointerSize, dtm);
            String sname = sanitizeFieldName(slot.name, "slot_" + (slot.offset / pointerSize));
            if (!usedNames.add(sname)) {
                sname = sname + "_0x" + Integer.toHexString(slot.offset);
                usedNames.add(sname);
            }
            String comment = (ms.ownerId != td.id && ms.ownerName != null && !ms.ownerName.isEmpty())
                    ? "inherited from " + ms.ownerName
                    : null;
            try {
                vft.replaceAtOffset(slot.offset, slotPtr, pointerSize, sname, comment);
            } catch (Exception ignored) {
            }
        }
    }

    private static final int[] ALIGN_POWERS = {2, 4, 8, 16, 32, 64, 128};

    private void pass25AlignAndPack(TaskMonitor monitor) throws Exception {
        if (ir.types == null) {
            return;
        }
        Map<Integer, Integer> inferredAlign = computeInferredAlignments();
        List<Integer> bottomUpIds = computeBottomUpCompositeOrder();
        Set<Composite> alignedSynth = new HashSet<>();

        // Align synthesized variant structs first, then synthesized unions (keeping packing=false).
        for (Composite comp : synthesizedComposites) {
            if (comp instanceof Structure) {
                alignSynthesizedComposite(comp, alignedSynth);
            }
        }
        for (Composite comp : synthesizedComposites) {
            if (comp instanceof Union) {
                alignSynthesizedComposite(comp, alignedSynth);
            }
        }

        for (int cid : bottomUpIds) {
            monitor.checkCancelled();
            IrModel.TypeDef td = defById.get(cid);
            DataType raw = resolved.get(cid);
            if (td == null || !(raw instanceof Composite comp)) {
                continue;
            }
            int targetAlign = inferredAlign.getOrDefault(cid, 1);
            int memberMax = maxDefinedMemberAlign(comp);
            if (memberMax > targetAlign) {
                targetAlign = memberMax;
            }

            if (comp instanceof Union u) {
                if (targetAlign > 1 && u.getLength() > 0 && (u.getLength() % targetAlign) == 0) {
                    try {
                        u.setExplicitMinimumAlignment(targetAlign);
                        compositesAligned++;
                    } catch (Exception ignored) {
                    }
                }
            } else if (comp instanceof Structure s) {
                alignAndSafelyPackStruct(s, targetAlign);
            }
        }

        for (Structure vft : vftables.values()) {
            try {
                if (vft.getAlignment() < pointerSize) {
                    vft.setExplicitMinimumAlignment(pointerSize);
                    compositesAligned++;
                }
            } catch (Exception ignored) {
            }
        }
    }

    private void alignSynthesizedComposite(Composite comp, Set<Composite> seen) {
        if (comp == null || !seen.add(comp)) {
            return;
        }
        int maxAlign = maxDefinedMemberAlign(comp);
        if (maxAlign > 1) {
            try {
                comp.setExplicitMinimumAlignment(maxAlign);
                compositesAligned++;
            } catch (Exception ignored) {
            }
        }
    }

    private void alignAndSafelyPackStruct(Structure s, int targetAlign) {
        if (s.getLength() > 0 && s.getNumDefinedComponents() > 0) {
            if (tryApplyPacking(s, targetAlign, 0)) {
                return;
            }
            for (int p : new int[]{1, 2, 4}) {
                if (targetAlign > p && tryApplyPacking(s, targetAlign, p)) {
                    return;
                }
            }
        }
        if (targetAlign > 1 && !s.isZeroLength() && s.getLength() > 0 && (s.getLength() % targetAlign) == 0) {
            try {
                if (s.getAlignment() < targetAlign) {
                    s.setExplicitMinimumAlignment(targetAlign);
                    compositesAligned++;
                }
            } catch (Exception ignored) {
            }
        }
    }

    private boolean tryApplyPacking(Structure s, int targetAlign, int explicitPack) {
        int minAlign = explicitPack > 0 ? Math.min(targetAlign, explicitPack) : targetAlign;
        StructureDataType scratch = new StructureDataType(s.getCategoryPath(), s.getName() + "__packchk", 0, dtm);
        if (explicitPack > 0) {
            scratch.setExplicitPackingValue(explicitPack);
        } else {
            scratch.setPackingEnabled(true);
        }
        if (minAlign > 1 && scratch.getAlignment() < minAlign) {
            scratch.setExplicitMinimumAlignment(minAlign);
        }

        DataTypeComponent[] origComps = s.getDefinedComponents();
        for (DataTypeComponent c : origComps) {
            try {
                if (c.isBitFieldComponent() && c.getDataType() instanceof BitFieldDataType bf) {
                    scratch.addBitField(bf.getBaseDataType(), bf.getDeclaredBitSize(), c.getFieldName(), c.getComment());
                } else {
                    scratch.add(c.getDataType(), c.getLength(), c.getFieldName(), c.getComment());
                }
            } catch (Exception ex) {
                return false;
            }
        }

        if (!matchesExactLayout(s, scratch)) {
            return false;
        }

        try {
            // setPackingEnabled/setExplicitPackingValue resets explicitMinimumAlignment, so set it first.
            if (explicitPack > 0) {
                s.setExplicitPackingValue(explicitPack);
            } else {
                s.setPackingEnabled(true);
            }
            if (minAlign > 1 && s.getAlignment() < minAlign) {
                s.setExplicitMinimumAlignment(minAlign);
            }
            structsPacked++;
            if (s.getAlignment() > 1) {
                compositesAligned++;
            }
            return true;
        } catch (Exception ex) {
            return false;
        }
    }

    private static boolean matchesExactLayout(Structure orig, Structure candidate) {
        if (orig.getLength() != candidate.getLength()) {
            return false;
        }
        DataTypeComponent[] a = orig.getDefinedComponents();
        DataTypeComponent[] b = candidate.getDefinedComponents();
        if (a.length != b.length) {
            return false;
        }
        for (int i = 0; i < a.length; i++) {
            DataTypeComponent ca = a[i];
            DataTypeComponent cb = b[i];
            if (ca.getOffset() != cb.getOffset() || ca.getLength() != cb.getLength()
                    || ca.isBitFieldComponent() != cb.isBitFieldComponent()) {
                return false;
            }
            if (ca.isBitFieldComponent()) {
                if (!(ca.getDataType() instanceof BitFieldDataType bfa)
                        || !(cb.getDataType() instanceof BitFieldDataType bfb)) {
                    return false;
                }
                if (bfa.getBitOffset() != bfb.getBitOffset() || bfa.getBitSize() != bfb.getBitSize()) {
                    return false;
                }
            }
        }
        return true;
    }

    private static int maxDefinedMemberAlign(Composite comp) {
        int max = 1;
        for (DataTypeComponent c : comp.getDefinedComponents()) {
            DataType dt = c.getDataType();
            if (dt instanceof BitFieldDataType bf) {
                dt = bf.getBaseDataType();
            }
            if (dt != null) {
                int a = dt.getAlignment();
                if (a > max) {
                    max = a;
                }
            }
        }
        return max;
    }

    private List<Integer> computeBottomUpCompositeOrder() {
        List<Integer> order = new ArrayList<>();
        Set<Integer> visited = new HashSet<>();
        Set<Integer> visiting = new HashSet<>();
        for (IrModel.TypeDef td : ir.types) {
            if ("union".equals(td.kind) || isStructKind(td.kind)) {
                dfsCompositeOrder(td.id, visited, visiting, order);
            }
        }
        return order;
    }

    private void dfsCompositeOrder(int id, Set<Integer> visited, Set<Integer> visiting, List<Integer> order) {
        if (visited.contains(id) || visiting.contains(id)) {
            return;
        }
        IrModel.TypeDef td = defById.get(id);
        if (td == null || (!"union".equals(td.kind) && !isStructKind(td.kind))) {
            return;
        }
        visiting.add(id);
        if (td.bases != null) {
            for (IrModel.BaseEntry b : td.bases) {
                if (!b.virtual) {
                    dfsCompositeOrder(b.type_id, visited, visiting, order);
                }
            }
        }
        if (td.fields != null) {
            for (IrModel.FieldEntry f : td.fields) {
                if (f.bitfield == null && f.type_id != null) {
                    Integer leaf = unwrapCompositeLeafId(f.type_id);
                    if (leaf != null) {
                        dfsCompositeOrder(leaf, visited, visiting, order);
                    }
                }
            }
        }
        visiting.remove(id);
        visited.add(id);
        order.add(id);
    }

    private Map<Integer, Integer> computeInferredAlignments() {
        Map<Integer, Integer> align = new HashMap<>();
        Set<Integer> visiting = new HashSet<>();
        for (IrModel.TypeDef td : ir.types) {
            computeNaturalAlign(td.id, align, visiting);
        }

        // Track structs that use #pragma pack (a field at an offset not divisible by its natural alignment)
        Set<Integer> pragmaPackedStructs = new HashSet<>();
        Map<Integer, Set<Integer>> observedOffsetsByComposite = new HashMap<>();

        for (IrModel.TypeDef td : ir.types) {
            if (!isStructKind(td.kind) || td.size <= 0) {
                continue;
            }
            boolean packedDown = false;
            if (td.bases != null) {
                for (IrModel.BaseEntry b : td.bases) {
                    if (b.virtual) {
                        continue;
                    }
                    int ba = align.getOrDefault(b.type_id, 1);
                    if (ba > 1 && (b.offset % ba) != 0) {
                        packedDown = true;
                        break;
                    }
                }
            }
            if (!packedDown && td.fields != null) {
                for (IrModel.FieldEntry f : td.fields) {
                    if (f.bitfield != null || f.type_id == null) {
                        continue;
                    }
                    int fa = computeNaturalAlign(f.type_id, align, visiting);
                    if (fa > 1 && (f.offset % fa) != 0) {
                        packedDown = true;
                        break;
                    }
                }
            }
            if (packedDown) {
                pragmaPackedStructs.add(td.id);
            } else {
                if (td.bases != null) {
                    for (IrModel.BaseEntry b : td.bases) {
                        if (!b.virtual) {
                            observedOffsetsByComposite.computeIfAbsent(b.type_id, k -> new HashSet<>()).add(b.offset);
                        }
                    }
                }
                if (td.fields != null) {
                    for (IrModel.FieldEntry f : td.fields) {
                        if (f.bitfield == null && f.type_id != null) {
                            Integer leaf = unwrapCompositeLeafId(f.type_id);
                            if (leaf != null) {
                                observedOffsetsByComposite.computeIfAbsent(leaf, k -> new HashSet<>()).add(f.offset);
                            }
                        }
                    }
                }
            }
        }

        // Infer __declspec(align(N)) from trailing struct padding and inter-field alignment gaps
        for (IrModel.TypeDef td : ir.types) {
            if (!isStructKind(td.kind) || td.size <= 0 || pragmaPackedStructs.contains(td.id)) {
                continue;
            }
            List<int[]> spans = buildSortedNonBitfieldSpans(td);
            int prevEnd = 0;
            for (int[] sp : spans) {
                int start = sp[0];
                int end = sp[1];
                int targetCid = sp[2];
                if (start > prevEnd && targetCid > 0) {
                    int gapAlign = smallestAlignForGap(prevEnd, start);
                    if (gapAlign > 1) {
                        raiseAlignIfConsistent(targetCid, gapAlign, align, observedOffsetsByComposite);
                    }
                }
                if (end > prevEnd) {
                    prevEnd = end;
                }
            }
            if (prevEnd > 0 && prevEnd < td.size) {
                int tailAlign = smallestAlignForGap(prevEnd, td.size);
                if (tailAlign > 1) {
                    raiseAlignIfConsistent(td.id, tailAlign, align, observedOffsetsByComposite);
                }
            }
        }

        // Propagate raised alignments upward through bases and fields to fixed point
        for (int pass = 0; pass < 8; pass++) {
            boolean changed = false;
            for (IrModel.TypeDef td : ir.types) {
                if (!"union".equals(td.kind) && !isStructKind(td.kind)) {
                    continue;
                }
                int cur = align.getOrDefault(td.id, 1);
                int max = cur;
                if (td.vftable_offset != null && pointerSize > max) {
                    max = pointerSize;
                }
                if (td.bases != null) {
                    for (IrModel.BaseEntry b : td.bases) {
                        if (!b.virtual) {
                            int ba = align.getOrDefault(b.type_id, 1);
                            if (ba > max) {
                                max = ba;
                            }
                        }
                    }
                }
                if (td.fields != null) {
                    for (IrModel.FieldEntry f : td.fields) {
                        int fa;
                        if (f.bitfield != null) {
                            fa = computeNaturalAlign(f.bitfield.base_type_id, align, visiting);
                        } else if (f.type_id != null) {
                            Integer leaf = unwrapCompositeLeafId(f.type_id);
                            fa = leaf != null ? align.getOrDefault(leaf, 1) : computeNaturalAlign(f.type_id, align, visiting);
                        } else {
                            fa = 1;
                        }
                        if (fa > max) {
                            max = fa;
                        }
                    }
                }
                if (max > cur) {
                    align.put(td.id, max);
                    changed = true;
                }
            }
            if (!changed) {
                break;
            }
        }
        return align;
    }

    private List<int[]> buildSortedNonBitfieldSpans(IrModel.TypeDef td) {
        List<int[]> spans = new ArrayList<>();
        if (td.bases != null) {
            for (IrModel.BaseEntry b : td.bases) {
                if (!b.virtual) {
                    int blen = expectedSizeOf(b.type_id);
                    if (blen > 0 && b.offset >= 0 && b.offset + blen <= td.size) {
                        spans.add(new int[]{b.offset, b.offset + blen, b.type_id});
                    }
                }
            }
        }
        if (td.vftable_offset != null) {
            spans.add(new int[]{td.vftable_offset, td.vftable_offset + pointerSize, -1});
        }
        if (td.fields != null) {
            for (IrModel.FieldEntry f : td.fields) {
                if (f.bitfield == null && f.type_id != null) {
                    int flen = expectedSizeOf(f.type_id);
                    Integer leaf = unwrapCompositeLeafId(f.type_id);
                    int targetCid = leaf != null ? leaf : -1;
                    if (flen > 0 && f.offset >= 0 && f.offset + flen <= td.size) {
                        spans.add(new int[]{f.offset, f.offset + flen, targetCid});
                    }
                } else if (f.bitfield != null) {
                    int blen = expectedSizeOf(f.bitfield.base_type_id);
                    if (blen > 0 && f.offset >= 0 && f.offset + blen <= td.size) {
                        spans.add(new int[]{f.offset, f.offset + blen, -1});
                    }
                }
            }
        }
        spans.sort(Comparator.comparingInt((int[] a) -> a[0]).thenComparingInt(a -> a[1]));
        return spans;
    }

    private static int smallestAlignForGap(int prevEnd, int targetOffset) {
        for (int a : ALIGN_POWERS) {
            int rounded = ((prevEnd + a - 1) / a) * a;
            if (rounded == targetOffset) {
                return a;
            }
        }
        return 1;
    }

    private void raiseAlignIfConsistent(
            int cid,
            int candidateAlign,
            Map<Integer, Integer> align,
            Map<Integer, Set<Integer>> observedOffsetsByComposite) {
        int cur = align.getOrDefault(cid, 1);
        if (candidateAlign <= cur) {
            return;
        }
        IrModel.TypeDef target = defById.get(cid);
        if (target == null || target.size <= 0 || (target.size % candidateAlign) != 0) {
            return;
        }
        Set<Integer> offsets = observedOffsetsByComposite.get(cid);
        if (offsets != null) {
            for (int off : offsets) {
                if ((off % candidateAlign) != 0) {
                    return;
                }
            }
        }
        align.put(cid, candidateAlign);
    }

    private Integer unwrapCompositeLeafId(Integer typeId) {
        Set<Integer> seen = new HashSet<>();
        Integer cur = typeId;
        while (cur != null && seen.add(cur)) {
            IrModel.TypeDef td = defById.get(cur);
            if (td == null) {
                return null;
            }
            if ("modifier".equals(td.kind) || "array".equals(td.kind)) {
                cur = td.target_id;
                continue;
            }
            if ("union".equals(td.kind) || isStructKind(td.kind)) {
                return td.id;
            }
            return null;
        }
        return null;
    }

    private int computeNaturalAlign(Integer typeId, Map<Integer, Integer> cache, Set<Integer> visiting) {
        if (typeId == null || typeId == 0) {
            return 1;
        }
        Integer cached = cache.get(typeId);
        if (cached != null) {
            return cached;
        }
        if (visiting.contains(typeId)) {
            return 1;
        }
        IrModel.TypeDef td = defById.get(typeId);
        if (td == null) {
            return 1;
        }
        visiting.add(typeId);
        int a;
        try {
            if ("primitive".equals(td.kind)) {
                int sz = td.pointer ? pointerSize : td.size;
                a = clampPow2Align(sz);
            } else if ("pointer".equals(td.kind)) {
                a = clampPow2Align(pointerSize);
            } else if ("modifier".equals(td.kind) || "array".equals(td.kind) || "enum".equals(td.kind)) {
                a = computeNaturalAlign(td.target_id, cache, visiting);
            } else if ("union".equals(td.kind) || isStructKind(td.kind)) {
                int simd = simdIntrinsicAlign(td.short_name);
                if (simd > 0) {
                    a = simd;
                } else {
                    int mx = 1;
                    if (td.vftable_offset != null) {
                        mx = Math.max(mx, clampPow2Align(pointerSize));
                    }
                    if (td.bases != null) {
                        for (IrModel.BaseEntry b : td.bases) {
                            if (!b.virtual) {
                                mx = Math.max(mx, computeNaturalAlign(b.type_id, cache, visiting));
                            }
                        }
                    }
                    if (td.fields != null) {
                        for (IrModel.FieldEntry f : td.fields) {
                            int fa = (f.bitfield != null)
                                    ? computeNaturalAlign(f.bitfield.base_type_id, cache, visiting)
                                    : computeNaturalAlign(f.type_id, cache, visiting);
                            mx = Math.max(mx, fa);
                        }
                    }
                    a = mx;
                }
            } else {
                a = 1;
            }
        } finally {
            visiting.remove(typeId);
        }
        cache.put(typeId, a);
        return a;
    }

    private static int clampPow2Align(int size) {
        if (size <= 1) return 1;
        if (size <= 2) return 2;
        if (size <= 4) return 4;
        return 8;
    }

    private static int simdIntrinsicAlign(String shortName) {
        if (shortName == null || shortName.isEmpty()) {
            return 0;
        }
        return switch (shortName) {
            case "__vector4", "__m128", "__m128i", "__m128d" -> 16;
            case "__m256", "__m256i", "__m256d" -> 32;
            case "__m512", "__m512i", "__m512d" -> 64;
            case "__m64" -> 8;
            default -> 0;
        };
    }

    public void importTypedef(IrModel.TypedefEntry te) {
        if (te == null || te.short_name == null || te.short_name.isEmpty()) {
            return;
        }
        DataType target = resolve(te.target_id);
        if (target == null || target == DataType.DEFAULT) {
            return;
        }
        String name = sanitizeComponentName(te.short_name);
        if (name.equals(target.getName())) {
            return;
        }
        CategoryPath cat = categoryFor(te.namespace);
        try {
            TypedefDataType tdt = new TypedefDataType(cat, name, target, dtm);
            dtm.addDataType(tdt, DataTypeConflictHandler.KEEP_HANDLER);
            typedefsCreated++;
        } catch (Exception ex) {
            Msg.debug(this, "Skipping typedef " + te.name + ": " + ex.getMessage());
        }
    }

    public void addConstant(IrModel.ConstantEntry c) {
        if (c == null || c.short_name == null || c.short_name.isEmpty()) {
            return;
        }
        CategoryPath cat = categoryFor(c.namespace);
        pendingConstantsByCat.computeIfAbsent(cat, k -> new ArrayList<>()).add(c);
    }

    public void finishConstants(TaskMonitor monitor) throws Exception {
        if (pendingConstantsByCat.isEmpty()) {
            return;
        }
        for (Map.Entry<CategoryPath, List<IrModel.ConstantEntry>> group : pendingConstantsByCat.entrySet()) {
            monitor.checkCancelled();
            int byteSize = 4;
            for (IrModel.ConstantEntry c : group.getValue()) {
                if (c.value < Integer.MIN_VALUE || c.value > Integer.MAX_VALUE) {
                    byteSize = 8;
                    break;
                }
            }
            EnumDataType edt = new EnumDataType(group.getKey(), "_pdb_constants", byteSize, dtm);
            Set<String> seenNames = new HashSet<>();
            for (IrModel.ConstantEntry c : group.getValue()) {
                String cname = sanitizeComponentName(c.short_name);
                if (cname.isEmpty()) {
                    continue;
                }
                if (!seenNames.add(cname)) {
                    cname = cname + "_0x" + Long.toHexString(c.value);
                    if (!seenNames.add(cname)) {
                        continue;
                    }
                }
                try {
                    edt.add(cname, c.value);
                    constantsImported++;
                } catch (IllegalArgumentException ignored) {
                }
            }
            if (edt.getCount() > 0) {
                dtm.addDataType(edt, DataTypeConflictHandler.REPLACE_HANDLER);
            }
        }
        pendingConstantsByCat.clear();
    }

    private DataType buildLazyType(IrModel.TypeDef def) {
        switch (def.kind) {
            case "pointer":
                if ("pointer_to_member_func".equals(def.pointer_mode) || "pointer_to_data_member".equals(def.pointer_mode)) {
                    int sz = def.size > 0 ? def.size : pointerSize;
                    if (sz != pointerSize) {
                        return Undefined.getUndefinedDataType(sz);
                    }
                }
                DataType pointee = resolve(def.pointee_id);
                if (pointee instanceof BitFieldDataType) {
                    pointee = VoidDataType.dataType;
                }
                int psz = def.size > 0 ? def.size : pointerSize;
                return new PointerDataType(pointee, psz, dtm);
            case "modifier":
                return resolve(def.target_id);
            case "array": {
                ensureTargetUnionsPopulated(def.target_id);
                DataType elem = sanitizeMemberDataType(resolve(def.target_id));
                int expectedElemLen = expectedSizeOf(def.target_id);
                int elemLen = expectedElemLen > 0 ? expectedElemLen : elem.getLength();
                if (elemLen <= 0 || def.size <= 0) {
                    return elem;
                }
                int count = Math.max(1, def.size / elemLen);
                int dtElemLen = elem.getLength() > 0 ? elem.getLength() : elemLen;
                return new ArrayDataType(elem, count, dtElemLen, dtm);
            }
            case "procedure":
            case "mfunction":
                return buildFunctionSignature(def);
            default:
                return DataType.DEFAULT;
        }
    }

    private void ensureTargetUnionsPopulated(Integer typeId) {
        Set<Integer> seen = new HashSet<>();
        Integer cur = typeId;
        while (cur != null && !seen.contains(cur)) {
            seen.add(cur);
            IrModel.TypeDef td = defById.get(cur);
            if (td == null) {
                return;
            }
            if ("union".equals(td.kind)) {
                ensureCompositePopulated(td.id);
                return;
            }
            if ("modifier".equals(td.kind) || "array".equals(td.kind)) {
                cur = td.target_id;
            } else {
                return;
            }
        }
    }

    private int expectedSizeOf(Integer typeId) {
        Set<Integer> seen = new HashSet<>();
        Integer cur = typeId;
        while (cur != null && !seen.contains(cur)) {
            seen.add(cur);
            IrModel.TypeDef td = defById.get(cur);
            if (td == null) {
                return 0;
            }
            if ("modifier".equals(td.kind)) {
                cur = td.target_id;
                continue;
            }
            if ("pointer".equals(td.kind)) {
                return td.size > 0 ? td.size : pointerSize;
            }
            if ("enum".equals(td.kind)) {
                cur = td.target_id;
                continue;
            }
            return td.size;
        }
        return 0;
    }

    private FunctionDefinitionDataType buildFunctionSignature(IrModel.TypeDef def) {
        String fname = "_fn_0x" + Integer.toHexString(def.id);
        FunctionDefinitionDataType fdef = new FunctionDefinitionDataType(new CategoryPath(rootCat, "_signatures"), fname, dtm);
        DataType ret = resolve(def.return_type_id);
        if (ret == DataType.DEFAULT || ret == null) {
            ret = VoidDataType.dataType;
        }
        fdef.setReturnType(sanitizeReturnDataType(ret));

        List<ParameterDefinition> params = new ArrayList<>();
        if ("mfunction".equals(def.kind) && def.this_type_id != null) {
            DataType thisDt = resolve(def.this_type_id);
            params.add(new ParameterDefinitionImpl("this", sanitizeParamDataType(thisDt), null));
        }
        if (def.arg_type_ids != null) {
            int idx = 0;
            for (Integer argId : def.arg_type_ids) {
                DataType argDt = resolve(argId);
                if (argDt == VoidDataType.dataType && def.arg_type_ids.size() == 1) {
                    break;
                }
                params.add(new ParameterDefinitionImpl("param_" + idx, sanitizeParamDataType(argDt), null));
                idx++;
            }
        }
        fdef.setArguments(params.toArray(new ParameterDefinition[0]));
        fdef.setVarArgs(def.varargs);
        boolean isNonStaticMethod = "mfunction".equals(def.kind) && def.this_type_id != null;
        try {
            String cc = mapCallingConvention(def.calling_convention, isNonStaticMethod);
            if (cc != null) {
                fdef.setCallingConvention(cc);
            }
        } catch (Exception ignored) {
        }
        return fdef;
    }

    public String getDefaultCallingConventionName() {
        return program.getCompilerSpec().getDefaultCallingConvention().getName();
    }

    public String mapCallingConvention(String cvConv) {
        return mapCallingConvention(cvConv, false);
    }

    public String mapCallingConvention(String cvConv, boolean isNonStaticMethod) {
        CompilerSpec spec = program.getCompilerSpec();
        String defaultName = spec.getDefaultCallingConvention().getName();
        boolean isX86 = ir.metadata != null && "x86".equalsIgnoreCase(ir.metadata.machine);
        if (!isX86 && isNonStaticMethod && spec.getCallingConvention("__thiscall") != null) {
            if (cvConv == null || cvConv.isEmpty() || "near_c".equals(cvConv)
                    || "thiscall".equals(cvConv) || "ppccall".equals(cvConv)) {
                return "__thiscall";
            }
        }
        if (cvConv == null || cvConv.isEmpty()) {
            if (isNonStaticMethod && spec.getCallingConvention("__thiscall") != null) {
                return "__thiscall";
            }
            return defaultName;
        }
        if ("thiscall".equals(cvConv) && spec.getCallingConvention("__thiscall") != null) {
            return "__thiscall";
        }
        if ("near_fast".equals(cvConv) && spec.getCallingConvention("__fastcall") != null) {
            return "__fastcall";
        }
        if ("near_std".equals(cvConv) && spec.getCallingConvention("__stdcall") != null) {
            return "__stdcall";
        }
        if ("near_c".equals(cvConv) && spec.getCallingConvention("__cdecl") != null) {
            return "__cdecl";
        }
        if ("vectorcall".equals(cvConv) && spec.getCallingConvention("__vectorcall") != null) {
            return "__vectorcall";
        }
        return defaultName;
    }

    public static boolean isStructKind(String kind) {
        return "struct".equals(kind) || "structure".equals(kind)
                || "class".equals(kind) || "interface".equals(kind);
    }

    private boolean isZeroSizedField(Integer typeId) {
        if (typeId == null) {
            return false;
        }
        IrModel.TypeDef def = defById.get(typeId);
        if (def == null) {
            return false;
        }
        if (isStructKind(def.kind) || "union".equals(def.kind) || "array".equals(def.kind)) {
            return def.size <= 0;
        }
        return false;
    }

    private DataType sanitizeMemberDataType(DataType dt) {
        if (dt == null || dt == VoidDataType.dataType) {
            return DataType.DEFAULT;
        }
        return dt;
    }

    private DataType sanitizeReturnDataType(DataType dt) {
        if (dt == null || dt == DataType.DEFAULT) {
            return VoidDataType.dataType;
        }
        return dt;
    }

    public DataType sanitizeParamDataType(DataType dt) {
        if (dt == null || dt == VoidDataType.dataType || dt == DataType.DEFAULT) {
            return Undefined4DataType.dataType;
        }
        return dt;
    }

    private DataType sanitizeBitfieldBase(DataType dt) {
        if (dt == BooleanDataType.dataType) {
            return UnsignedCharDataType.dataType;
        }
        if (BitFieldDataType.isValidBaseDataType(dt)) {
            return dt;
        }
        int len = dt != null ? dt.getLength() : 4;
        return switch (len) {
            case 1 -> UnsignedCharDataType.dataType;
            case 2 -> UnsignedShortDataType.dataType;
            case 8 -> UnsignedLongLongDataType.dataType;
            default -> UnsignedIntegerDataType.dataType;
        };
    }

    private void applyTypeSourceMetadata(DataType dt, IrModel.TypeDef td) {
        if (dt == null || td.source_file == null || td.source_file.isEmpty()) {
            return;
        }
        typesWithSource++;
        String desc;
        if ("method_c13".equals(td.source_origin)) {
            desc = "Inferred from " + td.source_file;
        } else if (td.source_line != null && td.source_line > 0) {
            desc = "Defined in " + td.source_file + ":" + td.source_line;
        } else {
            desc = "Defined in " + td.source_file;
        }
        try {
            dt.setDescription(desc);
        } catch (Exception ignored) {
        }
    }

    private CategoryPath categoryFor(List<String> namespace) {
        return categoryFor(namespace, null);
    }

    private CategoryPath categoryFor(List<String> namespace, String sourceFile) {
        CategoryPath cat = rootCat;
        if (groupByFile && sourceFile != null && !sourceFile.isEmpty()) {
            String fileFolder = extractFileFolderName(sourceFile);
            if (fileFolder != null && !fileFolder.isEmpty()) {
                cat = new CategoryPath(cat, fileFolder);
            }
        }
        if (namespace != null) {
            for (String part : namespace) {
                String clean = sanitizeComponentName(part);
                if (!clean.isEmpty()) {
                    cat = new CategoryPath(cat, clean);
                }
            }
        }
        return cat;
    }

    private static String extractFileFolderName(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return null;
        }
        String normalized = rawPath.replace('\\', '/').trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        int slash = normalized.lastIndexOf('/');
        String base = slash >= 0 ? normalized.substring(slash + 1) : normalized;
        String clean = sanitizeComponentName(base);
        return clean.isEmpty() ? null : clean;
    }

    private String safeDataTypeName(String raw, String fallback) {
        String candidate = sanitizeComponentName(raw);
        if (candidate.isEmpty()) {
            candidate = fallback;
        }
        if (candidate.startsWith("_anon_") && !usedAnonNames.add(candidate)) {
            return fallback;
        }
        return candidate;
    }

    private static String sanitizeFieldName(String raw, String fallback) {
        if (raw == null || raw.isEmpty()) {
            return fallback;
        }
        String s = raw.replace('/', '_').replace('\0', ' ').trim();
        return s.isEmpty() ? fallback : s;
    }

    private static String sanitizeComponentName(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace('/', '_').replace('\0', ' ').trim();
    }
}
