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

    private final Program program;
    private final DataTypeManager dtm;
    private final IrModel.IrRoot ir;
    private final boolean flattenAnonymousStructs;
    private final int pointerSize;
    private final CategoryPath rootCat;

    private final Map<Integer, IrModel.TypeDef> defById = new HashMap<>();
    private final Map<Integer, DataType> resolved = new HashMap<>();
    private final Map<Integer, Structure> vftables = new HashMap<>();
    private final Set<Integer> resolving = new HashSet<>();
    private final Set<String> usedAnonNames = new HashSet<>();

    public int enumsCreated;
    public int structsCreated;
    public int unionsCreated;
    public int vftablesCreated;
    public int typedefsCreated;
    public int fieldsPlaced;
    public int fieldsFlattened;
    public int fieldsSkipped;
    public int bitfieldsPlaced;
    public int bitfieldsFailed;

    public TypeImporter(Program program, IrModel.IrRoot ir, boolean flattenAnonymousStructs) {
        this.program = program;
        this.dtm = program.getDataTypeManager();
        this.ir = ir;
        this.flattenAnonymousStructs = flattenAnonymousStructs;
        this.pointerSize = (ir.metadata != null && ir.metadata.pointer_size > 0)
                ? ir.metadata.pointer_size
                : program.getDefaultPointerSize();
        this.rootCat = new CategoryPath("/PDB");
    }

    public void importAll(TaskMonitor monitor) throws Exception {
        if (ir.types != null) {
            for (IrModel.TypeDef td : ir.types) {
                defById.put(td.id, td);
            }
        }

        monitor.setMessage("PDB IR: Pass 1 - creating type shells...");
        pass1Shells(monitor);

        monitor.setMessage("PDB IR: Pass 2 - populating composites and vftables...");
        pass2Populate(monitor);

        monitor.setMessage("PDB IR: Pass 3 - creating typedefs...");
        pass3Typedefs(monitor);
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
        CategoryPath cat = categoryFor(td.namespace);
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
        resolved.put(td.id, added);
        enumsCreated++;
    }

    private void createUnionShell(IrModel.TypeDef td) {
        CategoryPath cat = categoryFor(td.namespace);
        String name = safeDataTypeName(td.short_name, "_anon_union_0x" + Integer.toHexString(td.id));
        UnionDataType udt = new UnionDataType(cat, name, dtm);
        udt.setPackingEnabled(false);
        DataType added = dtm.addDataType(udt, DataTypeConflictHandler.REPLACE_HANDLER);
        resolved.put(td.id, added);
        unionsCreated++;
    }

    private void createStructShell(IrModel.TypeDef td) {
        CategoryPath cat = categoryFor(td.namespace);
        String name = safeDataTypeName(td.short_name, "_anon_struct_0x" + Integer.toHexString(td.id));
        int sz = Math.max(0, td.size);
        StructureDataType sdt = new StructureDataType(cat, name, sz, dtm);
        sdt.setPackingEnabled(false);
        DataType added = dtm.addDataType(sdt, DataTypeConflictHandler.REPLACE_HANDLER);
        resolved.put(td.id, added);
        structsCreated++;

        if (td.vftable_slots != null && !td.vftable_slots.isEmpty()) {
            int maxEnd = 0;
            for (IrModel.VftableSlot s : td.vftable_slots) {
                if (s.offset + pointerSize > maxEnd) {
                    maxEnd = s.offset + pointerSize;
                }
            }
            StructureDataType vft = new StructureDataType(cat, name + "__vftable", Math.max(pointerSize, maxEnd), dtm);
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
        for (IrModel.TypeDef td : ir.types) {
            monitor.checkCancelled();
            if ("union".equals(td.kind)) {
                populateUnion(td);
            } else if (isStructKind(td.kind)) {
                populateStruct(td);
            }
        }
        for (IrModel.TypeDef td : ir.types) {
            monitor.checkCancelled();
            if (td.vftable_slots != null && !td.vftable_slots.isEmpty()) {
                populateVftable(td);
            }
        }
    }

    private void populateUnion(IrModel.TypeDef td) {
        DataType raw = resolved.get(td.id);
        if (!(raw instanceof Union union)) {
            return;
        }
        if (td.fields == null || td.fields.isEmpty()) {
            return;
        }
        for (IrModel.FieldEntry f : td.fields) {
            String fname = sanitizeFieldName(f.name, "field_0x" + Integer.toHexString(f.offset));
            if (f.bitfield != null) {
                DataType baseDt = sanitizeBitfieldBase(resolve(f.bitfield.base_type_id));
                try {
                    union.addBitField(baseDt, f.bitfield.bit_size, fname, null);
                    bitfieldsPlaced++;
                } catch (Exception ex) {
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
    }

    private void populateStruct(IrModel.TypeDef td) {
        DataType raw = resolved.get(td.id);
        if (!(raw instanceof Structure struct)) {
            return;
        }
        if (td.size <= 0) {
            return;
        }

        // Collect all non-bitfield offsets first so EBO bases or vptr don't overwrite real members at offset 0.
        Set<Integer> occupiedScalarOffsets = new HashSet<>();
        List<FlattenedMember> expandedFields = new ArrayList<>();
        if (td.fields != null) {
            expandFields(td.fields, 0, expandedFields, new HashSet<>(), new HashSet<>());
        }
        for (FlattenedMember fm : expandedFields) {
            if (fm.bitfield == null) {
                occupiedScalarOffsets.add(fm.offset);
            }
        }

        // 1. Place base classes
        Set<Integer> baseOffsets = new HashSet<>();
        if (td.bases != null) {
            int baseIdx = 0;
            for (IrModel.BaseEntry b : td.bases) {
                if (b.virtual) {
                    baseIdx++;
                    continue;
                }
                IrModel.TypeDef baseDef = defById.get(b.type_id);
                boolean emptyEbo = baseDef != null
                        && (baseDef.fields == null || baseDef.fields.isEmpty())
                        && occupiedScalarOffsets.contains(b.offset);
                if (emptyEbo) {
                    fieldsSkipped++;
                    baseIdx++;
                    continue;
                }
                DataType baseDt = sanitizeMemberDataType(resolve(b.type_id));
                int blen = baseDt.getLength();
                if (blen > 0 && b.offset >= 0 && b.offset + blen <= struct.getLength()) {
                    String bname = (baseDef != null && baseDef.short_name != null && !baseDef.short_name.isEmpty())
                            ? "base_" + sanitizeFieldName(baseDef.short_name, "b" + baseIdx)
                            : "base_" + baseIdx;
                    try {
                        struct.replaceAtOffset(b.offset, baseDt, blen, bname, "base class");
                        baseOffsets.add(b.offset);
                        fieldsPlaced++;
                    } catch (Exception ex) {
                        fieldsSkipped++;
                    }
                } else {
                    fieldsSkipped++;
                }
                baseIdx++;
            }
        }

        // 2. Place __vftable pointer if this class introduces a vptr not covered by a base or field at voff
        Structure vft = vftables.get(td.id);
        if (vft != null && td.vftable_offset != null) {
            int voff = td.vftable_offset;
            if (voff >= 0 && voff + pointerSize <= struct.getLength()
                    && !baseOffsets.contains(voff)
                    && !occupiedScalarOffsets.contains(voff)) {
                try {
                    PointerDataType vptr = new PointerDataType(vft, pointerSize, dtm);
                    struct.replaceAtOffset(voff, vptr, pointerSize, "__vftable", "virtual method table pointer");
                    fieldsPlaced++;
                } catch (Exception ignored) {
                }
            }
        }

        // 3. Place regular fields (non-bitfields) and track offsets
        for (FlattenedMember fm : expandedFields) {
            if (fm.bitfield != null) {
                continue;
            }
            if (isZeroSizedField(fm.type_id)) {
                fieldsSkipped++;
                continue;
            }
            DataType fdt = sanitizeMemberDataType(resolve(fm.type_id));
            int len = fdt.getLength();
            if (len <= 0 || fm.offset < 0) {
                fieldsSkipped++;
                continue;
            }
            if (fm.offset + len > struct.getLength()) {
                fieldsSkipped++;
                continue;
            }
            try {
                struct.replaceAtOffset(fm.offset, fdt, len, fm.name, fm.comment);
                fieldsPlaced++;
            } catch (Exception ex) {
                fieldsSkipped++;
            }
        }

        // 4. Place bitfields using insertBitFieldAt (CodeView position is already LSB-relative, matching Ghidra BE/LE)
        for (FlattenedMember fm : expandedFields) {
            if (fm.bitfield == null) {
                continue;
            }
            IrModel.BitfieldInfo bf = fm.bitfield;
            DataType baseDt = sanitizeBitfieldBase(resolve(bf.base_type_id));
            int byteWidth = baseDt.getLength();
            if (byteWidth <= 0 || bf.bit_size <= 0 || bf.bit_offset < 0
                    || fm.offset < 0 || fm.offset + byteWidth > struct.getLength()
                    || bf.bit_offset + bf.bit_size > byteWidth * 8) {
                bitfieldsFailed++;
                continue;
            }
            try {
                struct.insertBitFieldAt(fm.offset, byteWidth, bf.bit_offset, baseDt, bf.bit_size, fm.name, fm.comment);
                bitfieldsPlaced++;
            } catch (Exception ex) {
                bitfieldsFailed++;
            }
        }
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

    private void populateVftable(IrModel.TypeDef td) {
        Structure vft = vftables.get(td.id);
        if (vft == null) {
            return;
        }
        if (td.vftable_parent_id != null) {
            Structure parentVft = vftables.get(td.vftable_parent_id);
            if (parentVft != null && parentVft.getLength() > 0 && parentVft.getLength() <= vft.getLength()) {
                try {
                    vft.replaceAtOffset(0, parentVft, parentVft.getLength(), "_base_vftable", null);
                } catch (Exception ignored) {
                }
            }
        }
        for (IrModel.VftableSlot slot : td.vftable_slots) {
            if (slot.offset < 0 || slot.offset + pointerSize > vft.getLength()) {
                continue;
            }
            DataType fnType = resolve(slot.type_id);
            DataType slotPtr = new PointerDataType(fnType, pointerSize, dtm);
            String sname = sanitizeFieldName(slot.name, "slot_" + (slot.offset / pointerSize));
            try {
                vft.replaceAtOffset(slot.offset, slotPtr, pointerSize, sname, null);
            } catch (Exception ignored) {
            }
        }
    }

    private void pass3Typedefs(TaskMonitor monitor) throws Exception {
        if (ir.typedefs == null) {
            return;
        }
        for (IrModel.TypedefEntry te : ir.typedefs) {
            monitor.checkCancelled();
            if (te.short_name == null || te.short_name.isEmpty()) {
                continue;
            }
            DataType target = resolve(te.target_id);
            if (target == null || target == DataType.DEFAULT) {
                continue;
            }
            String name = sanitizeComponentName(te.short_name);
            if (name.equals(target.getName())) {
                continue;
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
                DataType elem = sanitizeMemberDataType(resolve(def.target_id));
                int elemLen = elem.getLength();
                if (elemLen <= 0 || def.size <= 0) {
                    return elem;
                }
                int count = Math.max(1, def.size / elemLen);
                return new ArrayDataType(elem, count, elemLen, dtm);
            }
            case "procedure":
            case "mfunction":
                return buildFunctionSignature(def);
            default:
                return DataType.DEFAULT;
        }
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
        try {
            String cc = mapCallingConvention(def.calling_convention);
            if (cc != null) {
                fdef.setCallingConvention(cc);
            }
        } catch (Exception ignored) {
        }
        return fdef;
    }

    public String mapCallingConvention(String cvConv) {
        CompilerSpec spec = program.getCompilerSpec();
        String defaultName = spec.getDefaultCallingConvention().getName();
        if (cvConv == null || cvConv.isEmpty()) {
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

    private CategoryPath categoryFor(List<String> namespace) {
        CategoryPath cat = rootCat;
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
