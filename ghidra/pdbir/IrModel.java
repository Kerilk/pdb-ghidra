package pdbir;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/**
 * POJO model matching the versioned JSON IR emitted by {@code pdb-export-ghidra}.
 */
public final class IrModel {

    public static final class IrRoot {
        public int schema_version;
        public Metadata metadata;
        public List<TypeDef> types;
        public List<TypedefEntry> typedefs;
        public List<ConstantEntry> constants;
        public List<FunctionEntry> functions;
        public List<ThunkEntry> thunks;
        public List<GlobalEntry> globals;
        public List<PublicEntry> publics;
        public List<LabelEntry> labels;
        public List<SourceFileEntry> source_files;
        public List<String> inlinees;
        public List<long[]> call_sites;
        public List<long[]> heap_alloc_sites;
        public List<long[]> inline_sites;
        public List<long[]> line_entries;
    }

    public static final class Metadata {
        public String machine;
        public String endian;
        public int pointer_size;
        public String guid;
        public Integer age;
        public boolean has_ipi_type_sources;
    }

    public static final class TypeDef {
        public int id;
        public String kind;
        public String primitive;
        public boolean pointer;
        public int size;
        public String pointer_mode;
        public Integer pointee_id;
        public Integer target_id;

        @SerializedName("const")
        public boolean isConst;

        @SerializedName("volatile")
        public boolean isVolatile;

        public String name;
        public String short_name;
        public List<String> namespace;
        public boolean anonymous;
        public boolean forward_ref;
        public String source_file;
        public Integer source_line;
        public String source_origin;
        public List<EnumeratorEntry> enumerators;
        public List<FieldEntry> fields;
        public List<BaseEntry> bases;
        public Integer vftable_offset;
        public Integer vftable_parent_id;
        public List<VftableSlot> vftable_slots;
        public Integer return_type_id;
        public Integer class_type_id;
        public Integer this_type_id;
        public String calling_convention;
        public boolean varargs;
        public int this_adjustment;
        public List<Integer> arg_type_ids;
    }

    public static final class EnumeratorEntry {
        public String name;
        public long value;
    }

    public static final class FieldEntry {
        public String name;
        public int offset;
        public Integer type_id;
        public BitfieldInfo bitfield;
    }

    public static final class BitfieldInfo {
        public int base_type_id;
        public int bit_offset;
        public int bit_size;
    }

    public static final class BaseEntry {
        public int type_id;
        public int offset;
        public boolean virtual;
        public Integer vbptr_offset;
        public Integer vbtable_index;
    }

    public static final class VftableSlot {
        public int offset;
        public String name;
        public Integer type_id;
    }

    public static final class TypedefEntry {
        public String name;
        public String short_name;
        public List<String> namespace;
        public int target_id;
    }

    public static final class FunctionEntry {
        public long rva;
        public long size;
        public String name;
        public String short_name;
        public List<String> namespace;
        public String scope;
        public Integer type_id;
        public Integer frame_size;
        public String frame_local_base;
        public String frame_param_base;
        public List<String> frame_flags;
        public boolean no_return;
        public boolean this_eliminated;
        public String this_register;
        public List<VarEntry> params;
        public List<VarEntry> locals;
        public List<LabelEntry> labels;
    }

    public static final class LabelEntry {
        public long rva;
        public String name;
    }

    public static final class ConstantEntry {
        public String name;
        public String short_name;
        public List<String> namespace;
        public long value;
        public Integer type_id;
    }

    public static final class ThunkEntry {
        public long rva;
        public int size;
        public String name;
        public String short_name;
        public List<String> namespace;
        public String ordinal;
    }

    public static final class VarEntry {
        public String name;
        public Integer type_id;
        public String storage;
        public String register;
        public Integer offset;
        public Integer first_use_offset;
        public boolean dead;
    }

    public static final class GlobalEntry {
        public long rva;
        public Integer tls_offset;
        public Integer segment;
        public String name;
        public String short_name;
        public List<String> namespace;
        public String scope;
        public Integer type_id;
        public Integer vftable_class_id;
    }

    public static final class PublicEntry {
        public long rva;
        public String name;
        public String short_name;
        public List<String> namespace;
        public boolean is_code;
        public boolean is_function;
        public Integer vftable_class_id;
    }

    public static final class SourceFileEntry {
        public int id;
        public String path;
        public String checksum_type;
        public String checksum_hex;
    }

    private IrModel() {
    }
}
