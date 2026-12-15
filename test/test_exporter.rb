# frozen_string_literal: true

require "minitest/autorun"
require "json"
require_relative "../exporter/lib/pdb_ghidra"

class TestExporter < Minitest::Test
  def test_split_cpp_name_simple
    ns, short = PdbGhidra::Exporter.split_cpp_name("Foo::Bar::Baz")
    assert_equal %w[Foo Bar], ns
    assert_equal "Baz", short
  end

  def test_split_cpp_name_preserves_template_colons
    ns, short = PdbGhidra::Exporter.split_cpp_name("std::vector<NS::Item, std::allocator<NS::Item> >::push_back")
    assert_equal ["std", "vector<NS::Item, std::allocator<NS::Item> >"], ns
    assert_equal "push_back", short
  end

  def test_split_cpp_name_handles_operators
    ns, short = PdbGhidra::Exporter.split_cpp_name("App::Ptr::operator->")
    assert_equal %w[App Ptr], ns
    assert_equal "operator->", short

    ns2, short2 = PdbGhidra::Exporter.split_cpp_name("App::Stream::operator<<")
    assert_equal %w[App Stream], ns2
    assert_equal "operator<<", short2
  end

  def test_anonymous_short_name_detection
    assert PdbGhidra::Exporter.anonymous_short_name?("")
    assert PdbGhidra::Exporter.anonymous_short_name?("<unnamed-tag>")
    assert PdbGhidra::Exporter.anonymous_short_name?("<unnamed-type-bitfields>")
    assert PdbGhidra::Exporter.anonymous_short_name?("<anonymous-tag>")
    assert PdbGhidra::Exporter.anonymous_short_name?("__unnamed")
    refute PdbGhidra::Exporter.anonymous_short_name?("NormalStruct")
  end

  FakeGuid = Struct.new(:to_s)
  FakeInfoHeader = Struct.new(:guid, :age)
  FakeInfoStream = Struct.new(:header)
  FakeDbiHeader = Struct.new(:machine)
  FakeDbiStream = Struct.new(:header)
  FakeNumeric = Struct.new(:value)
  FakePtrAttrs = Struct.new(:pointer_mode, :size)
  FakePointerPayload = Struct.new(:attributes, :pointee_type, :size, :const?, :volatile?)
  FakeModifier = Struct.new(:modified_type, :const?, :volatile?)
  FakeTypeProps = Struct.new(:fwdref?, :has_unique_name?)
  FakeClassPayload = Struct.new(:member_count, :property, :field_list, :vtable_shape, :byte_size, :name, :unique_name) do
    def forward_ref? = property.fwdref?
    def has_unique_name? = property.has_unique_name?
  end
  FakeEnumPayload = Struct.new(:enumerator_count, :property, :underlying_type, :field_list, :name, :unique_name) do
    def forward_ref? = property.fwdref?
    def has_unique_name? = property.has_unique_name?
  end
  FakeBitFieldPayload = Struct.new(:underlying_type, :length, :position)
  FakeFieldList = Struct.new(:entries)
  FakeProcPayload = Struct.new(:return_type, :calling_convention, :arg_list_type)
  FakeMFuncPayload = Struct.new(:return_type, :class_type, :this_type, :calling_convention, :this_pointer_adjustment, :arg_list_type)
  FakeArgList = Struct.new(:arg_types)
  FakeUdtModSrcLine = Struct.new(:udt_type, :file_id_or_mod, :source_file_id, :line_number)
  FakeUdtSrcLine = Struct.new(:udt_type, :source_file_id, :line_number)
  FakeStringId = Struct.new(:substrings_id, :text)
  FakeFragHeader = Struct.new(:reloc_segment, :reloc_offset, :code_size)
  FakeBlockHeader = Struct.new(:file_checksum_offset)
  FakeBlock = Struct.new(:header, :lines)
  FakeLineFrag = Struct.new(:header, :blocks)
  FakeChecksum = Struct.new(:file_name_offset, :hash_type, :checksum_hex)
  FakeSymStream = Struct.new(:records, :publics)
  FakeTypeRec = Struct.new(:type_index, :kind, :payload)
  FakeSymRec = Struct.new(:kind, :payload)

  class FakeResolver
    def initialize(tpi_map, field_lists)
      @tpi_map = tpi_map
      @field_lists = field_lists
    end

    def repair_split_fieldlists! = []

    def flatten_field_list(fl_ti)
      @field_lists[fl_ti] || []
    end

    def resolve_full_definition(ti)
      @tpi_map[ti]
    end

    def segment_offset_to_rva(seg, off, omap: true)
      return nil unless seg == 1

      0x10000 + off
    end
  end

  def test_build_ir_exports_canonical_types_bitfields_vftable_and_syms
    fl_enum = 0x1001
    enum_ti = 0x1002
    bf_ti   = 0x1003
    fl_cls  = 0x1004
    cls_ti  = 0x1005
    mfn_ti  = 0x1006
    args_ti = 0x1007
    vts_ti  = 0x1008

    enum_entry = PDB::CodeView::FieldList::Enumerator.new
    enum_entry.name = "FLAG_A"
    enum_entry.value = FakeNumeric.new(1)

    bf_member = PDB::CodeView::FieldList::DataMember.new
    bf_member.name = "bits"
    bf_member.member_type = bf_ti
    bf_member.offset = FakeNumeric.new(4)

    vft_tab = PDB::CodeView::FieldList::VFuncTab.new

    vmethod = PDB::CodeView::FieldList::OneMethod.new
    vattr = PDB::CodeView::FieldAttributes.new
    vattr.method_kind = :intro_virt
    vmethod.attributes = vattr
    vmethod.method_type = mfn_ti
    vmethod.vtable_offset = 0
    vmethod.name = "Update"

    field_lists = {
      fl_enum => [enum_entry],
      fl_cls  => [vft_tab, bf_member, vmethod]
    }

    tpi_map = {
      enum_ti => FakeTypeRec.new(enum_ti, :enum, FakeEnumPayload.new(1, FakeTypeProps.new(false, false), 0x74, fl_enum, "Game::Kind", nil)),
      bf_ti   => FakeTypeRec.new(bf_ti, :bitfield, FakeBitFieldPayload.new(0x75, 3, 2)),
      cls_ti  => FakeTypeRec.new(cls_ti, :class, FakeClassPayload.new(3, FakeTypeProps.new(false, false), fl_cls, vts_ti, FakeNumeric.new(8), "Game::Entity", nil)),
      mfn_ti  => FakeTypeRec.new(mfn_ti, :procedure, FakeProcPayload.new(0x03, :near_c, args_ti)),
      args_ti => FakeTypeRec.new(args_ti, :arglist, FakeArgList.new([0x74]))
    }

    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    udt = PDB::CodeView::SymbolRecord.allocate
    udt_p = PDB::CodeView::SymbolPayloads::UDT.new
    udt_p.name = "Game::EntityAlias"
    udt_p.type_index = cls_ti
    udt.define_singleton_method(:kind) { :s_udt }
    udt.define_singleton_method(:payload) { udt_p }

    gdata = PDB::CodeView::SymbolPayloads::Data32.new
    gdata.name = "Game::g_instance"
    gdata.segment = 1
    gdata.offset = 0x200
    gdata.type_index = cls_ti

    gproc = PDB::CodeView::SymbolPayloads::Proc32.new
    gproc.name = "Game::Entity::Update"
    gproc.segment = 1
    gproc.offset = 0x100
    gproc.code_size = 0x40
    gproc.type_index = mfn_ti

    param_sym = PDB::CodeView::SymbolPayloads::Register.new
    param_sym.name = "delta"
    param_sym.type_index = 0x74
    param_sym.register = 4 # PPC r3

    thunk = PDB::CodeView::SymbolPayloads::Thunk32.new
    thunk.name = "Game::Entity::vcall_thunk"
    thunk.segment = 1
    thunk.offset = 0x180
    thunk.length = 8
    thunk.ordinal = :adjustor

    mod = Object.new
    mod.define_singleton_method(:symbols) do
      [
        FakeSymRec.new(:s_gproc32, gproc),
        FakeSymRec.new(:s_register, param_sym),
        FakeSymRec.new(:s_end, nil),
        FakeSymRec.new(:s_thunk32, thunk),
        FakeSymRec.new(:s_end, nil)
      ]
    end
    mod.define_singleton_method(:file_checksums) { nil }
    mod.define_singleton_method(:line_fragments) { [] }

    vft_pub = PDB::CodeView::SymbolPayloads::Public32.new
    vft_pub.name = "??_7Entity@Game@@6B@"
    vft_pub.segment = 1
    vft_pub.offset = 0x500
    vft_flags = PDB::CodeView::SymbolPayloads::Public32::Flags.new
    vft_pub.flags = vft_flags

    fake_resolver = FakeResolver.new(tpi_map, field_lists)
    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { fake_resolver }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([udt, FakeSymRec.new(:s_gdata32, gdata)], [FakeSymRec.new(:s_pub32, vft_pub)]) }
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, stats = PdbGhidra::Exporter.new(fake_pdb).build_ir
    assert_equal 1, ir[:schema_version]
    assert_equal "big", ir[:metadata][:endian]
    assert_equal 4, ir[:metadata][:pointer_size]
    assert_equal 1, stats[:vftables]
    assert_equal 1, stats[:typedefs]
    assert_equal 1, stats[:functions]
    assert_equal 1, stats[:thunks]
    assert_equal 1, stats[:globals]
    assert_equal 1, stats[:publics]

    assert_equal "adjustor", ir[:thunks].first[:ordinal]
    assert_equal 0x10180, ir[:thunks].first[:rva]
    assert_equal cls_ti, ir[:publics].first[:vftable_class_id]

    cls = ir[:types].find { |t| t[:id] == cls_ti }
    assert_equal "Entity", cls[:short_name]
    assert_equal ["Game"], cls[:namespace]
    assert_equal 0, cls[:vftable_offset]
    assert_equal 1, cls[:vftable_slots].size
    assert_equal "Update", cls[:vftable_slots].first[:name]

    bf_field = cls[:fields].first
    assert_equal 4, bf_field[:offset]
    assert_equal({ base_type_id: 0x75, bit_offset: 2, bit_size: 3 }, bf_field[:bitfield])

    fn = ir[:functions].first
    assert_equal 0x10100, fn[:rva]
    assert_equal ["Game", "Entity"], fn[:namespace]
    assert_equal "Update", fn[:short_name]
    assert_equal "delta", fn[:params].first[:name]
    assert_equal "r3", fn[:params].first[:register]
  end

  def test_structure_records_emit_struct_kind_and_anonymous_flag
    anon_ti = 0x1010
    outer_ti = 0x1011
    fl_anon = 0x1012
    fl_outer = 0x1013

    m_inner = PDB::CodeView::FieldList::DataMember.new
    m_inner.name = "x"
    m_inner.member_type = 0x74
    m_inner.offset = FakeNumeric.new(0)

    m_outer = PDB::CodeView::FieldList::DataMember.new
    m_outer.name = "bitfields"
    m_outer.member_type = anon_ti
    m_outer.offset = FakeNumeric.new(4)

    tpi_map = {
      anon_ti  => FakeTypeRec.new(anon_ti, :structure, FakeClassPayload.new(1, FakeTypeProps.new(false, false), fl_anon, 0, FakeNumeric.new(4), "Outer::<unnamed-type-bitfields>", nil)),
      outer_ti => FakeTypeRec.new(outer_ti, :structure, FakeClassPayload.new(1, FakeTypeProps.new(false, false), fl_outer, 0, FakeNumeric.new(8), "Outer", nil))
    }
    field_lists = { fl_anon => [m_inner], fl_outer => [m_outer] }

    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, field_lists) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { {} }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    anon = ir[:types].find { |t| t[:id] == anon_ti }
    outer = ir[:types].find { |t| t[:id] == outer_ti }
    assert_equal "struct", anon[:kind]
    assert_equal true, anon[:anonymous]
    assert_equal "_anon_struct_0x1010", anon[:short_name]
    assert_equal "struct", outer[:kind]
    assert_equal false, outer[:anonymous]
    assert_equal "Outer", outer[:short_name]
  end

  def test_varargs_detection_on_procedure_and_mfunction
    cls_ti = 0x1020
    fl_cls = 0x1021
    proc_ti = 0x1022
    mfn_ti = 0x1023
    args_proc = 0x1024
    args_mfn = 0x1025
    this_ptr = 0x1026

    tpi_map = {
      cls_ti    => FakeTypeRec.new(cls_ti, :class, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_cls, 0, FakeNumeric.new(4), "Logger", nil)),
      this_ptr  => FakeTypeRec.new(this_ptr, :pointer, FakePointerPayload.new(FakePtrAttrs.new(:vanilla, 4), cls_ti, 4, false, false)),
      proc_ti   => FakeTypeRec.new(proc_ti, :procedure, FakeProcPayload.new(0x03, :near_c, args_proc)),
      mfn_ti    => FakeTypeRec.new(mfn_ti, :mfunction, FakeMFuncPayload.new(0x03, cls_ti, this_ptr, :near_c, 0, args_mfn)),
      args_proc => FakeTypeRec.new(args_proc, :arglist, FakeArgList.new([0x74, 0])),
      args_mfn  => FakeTypeRec.new(args_mfn, :arglist, FakeArgList.new([0x74, 0x75, 0]))
    }

    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    gproc = PDB::CodeView::SymbolPayloads::Proc32.new
    gproc.name = "log_printf"
    gproc.segment = 1
    gproc.offset = 0x100
    gproc.code_size = 0x20
    gproc.type_index = proc_ti

    param_fmt = PDB::CodeView::SymbolPayloads::Register.new
    param_fmt.name = "level"
    param_fmt.type_index = 0x74
    param_fmt.register = 4

    mod = Object.new
    mod.define_singleton_method(:symbols) do
      [
        FakeSymRec.new(:s_gproc32, gproc),
        FakeSymRec.new(:s_register, param_fmt),
        FakeSymRec.new(:s_end, nil)
      ]
    end
    mod.define_singleton_method(:file_checksums) { nil }
    mod.define_singleton_method(:line_fragments) { [] }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, { fl_cls => [] }) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    proc_def = ir[:types].find { |t| t[:id] == proc_ti }
    mfn_def = ir[:types].find { |t| t[:id] == mfn_ti }
    assert_equal true, proc_def[:varargs]
    assert_equal [0x74], proc_def[:arg_type_ids]
    assert_equal true, mfn_def[:varargs]
    assert_equal [0x74, 0x75], mfn_def[:arg_type_ids]

    fn = ir[:functions].first
    assert_equal 1, fn[:params].size
    assert_equal "level", fn[:params].first[:name]
  end

  def test_ipi_type_sources_are_authoritative
    s1_ti = 0x1030
    s2_ti = 0x1031
    fl1 = 0x1032
    fl2 = 0x1033
    str_ti = 0x1034

    tpi_map = {
      s1_ti => FakeTypeRec.new(s1_ti, :structure, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl1, 0, FakeNumeric.new(4), "Alpha", nil)),
      s2_ti => FakeTypeRec.new(s2_ti, :enum, FakeEnumPayload.new(0, FakeTypeProps.new(false, false), 0x74, fl2, "BetaEnum", nil))
    }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    ipi_map = {
      str_ti => FakeTypeRec.new(str_ti, :string_id, FakeStringId.new(0, "include\\beta.hpp")),
      0x1035 => FakeTypeRec.new(0x1035, :udt_mod_src_line, FakeUdtModSrcLine.new(s1_ti, 1, 10, 42)),
      0x1036 => FakeTypeRec.new(0x1036, :udt_src_line, FakeUdtSrcLine.new(s2_ti, str_ti, 99))
    }
    ipi = Object.new
    ipi.define_singleton_method(:records) { ipi_map.values }
    ipi.define_singleton_method(:[]) { |id| ipi_map[id] }

    names = Object.new
    names.define_singleton_method(:string_at) { |off| off == 10 ? "src\\alpha.h" : nil }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, { fl1 => [], fl2 => [] }) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:ipi_stream) { ipi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:amd64)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { {} }
    fake_pdb.define_singleton_method(:names) { names }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, stats = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    assert_equal true, ir[:metadata][:has_ipi_type_sources]
    assert_equal 2, stats[:type_sources]

    t1 = ir[:types].find { |t| t[:id] == s1_ti }
    t2 = ir[:types].find { |t| t[:id] == s2_ti }
    assert_equal "src\\alpha.h", t1[:source_file]
    assert_equal 42, t1[:source_line]
    assert_equal "ipi", t1[:source_origin]
    assert_equal "include\\beta.hpp", t2[:source_file]
    assert_equal 99, t2[:source_line]
    assert_equal "ipi", t2[:source_origin]
  end

  def test_c13_method_fallback_prefers_header_over_cpp
    cls_ti = 0x1040
    fl_cls = 0x1041
    mfn_ti = 0x1042
    args_ti = 0x1043

    tpi_map = {
      cls_ti  => FakeTypeRec.new(cls_ti, :class, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_cls, 0, FakeNumeric.new(4), "Widget", nil)),
      mfn_ti  => FakeTypeRec.new(mfn_ti, :mfunction, FakeMFuncPayload.new(0x03, cls_ti, 0, :near_c, 0, args_ti)),
      args_ti => FakeTypeRec.new(args_ti, :arglist, FakeArgList.new([]))
    }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    p_hdr = PDB::CodeView::SymbolPayloads::Proc32.new
    p_hdr.name = "Widget::InlineGet"
    p_hdr.segment = 1
    p_hdr.offset = 0x10
    p_hdr.code_size = 8
    p_hdr.type_index = mfn_ti

    p_cpp = PDB::CodeView::SymbolPayloads::Proc32.new
    p_cpp.name = "Widget::Update"
    p_cpp.segment = 1
    p_cpp.offset = 0x20
    p_cpp.code_size = 16
    p_cpp.type_index = mfn_ti

    p_cpp2 = PDB::CodeView::SymbolPayloads::Proc32.new
    p_cpp2.name = "Widget::Render"
    p_cpp2.segment = 1
    p_cpp2.offset = 0x30
    p_cpp2.code_size = 16
    p_cpp2.type_index = mfn_ti

    checksums = Object.new
    checksums.define_singleton_method(:at_offset) do |off|
      off == 0 ? FakeChecksum.new(100, :none, nil) : FakeChecksum.new(200, :none, nil)
    end
    names = Object.new
    names.define_singleton_method(:string_at) do |off|
      off == 100 ? "inc\\Widget.h" : "src\\Widget.cpp"
    end

    frags = [
      FakeLineFrag.new(FakeFragHeader.new(1, 0x10, 8), [FakeBlock.new(FakeBlockHeader.new(0), [])]),
      FakeLineFrag.new(FakeFragHeader.new(1, 0x20, 16), [FakeBlock.new(FakeBlockHeader.new(1), [])]),
      FakeLineFrag.new(FakeFragHeader.new(1, 0x30, 16), [FakeBlock.new(FakeBlockHeader.new(1), [])])
    ]

    mod = Object.new
    mod.define_singleton_method(:symbols) do
      [
        FakeSymRec.new(:s_gproc32, p_hdr), FakeSymRec.new(:s_end, nil),
        FakeSymRec.new(:s_gproc32, p_cpp), FakeSymRec.new(:s_end, nil),
        FakeSymRec.new(:s_gproc32, p_cpp2), FakeSymRec.new(:s_end, nil)
      ]
    end
    mod.define_singleton_method(:file_checksums) { checksums }
    mod.define_singleton_method(:line_fragments) { frags }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, { fl_cls => [] }) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { names }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, stats = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    assert_equal false, ir[:metadata][:has_ipi_type_sources]
    assert_equal 1, stats[:type_sources]

    cls = ir[:types].find { |t| t[:id] == cls_ti }
    assert_equal "inc\\Widget.h", cls[:source_file]
    assert_nil cls[:source_line]
    assert_equal "method_c13", cls[:source_origin]
  end

  def test_virtual_base_class_exports_vtable_index
    base_ti = 0x1050
    derived_ti = 0x1051
    fl_base = 0x1052
    fl_derived = 0x1053

    vbase = PDB::CodeView::FieldList::VirtualBaseClass.new
    vbase.base_type = base_ti
    vbase.vbptr_offset = FakeNumeric.new(8)
    vbase.vtable_index = FakeNumeric.new(2)

    tpi_map = {
      base_ti    => FakeTypeRec.new(base_ti, :class, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_base, 0, FakeNumeric.new(4), "VBase", nil)),
      derived_ti => FakeTypeRec.new(derived_ti, :class, FakeClassPayload.new(1, FakeTypeProps.new(false, false), fl_derived, 0, FakeNumeric.new(16), "Derived", nil))
    }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, { fl_base => [], fl_derived => [vbase] }) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:amd64)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { {} }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    derived = ir[:types].find { |t| t[:id] == derived_ti }
    assert_equal [{ type_id: base_ti, vbptr_offset: 8, vbtable_index: 2, virtual: true }], derived[:bases]
  end

  def test_polymorphic_base_selection_under_empty_base_optimization
    empty_ti = 0x1060
    poly_base_ti = 0x1061
    derived_ti = 0x1062
    fl_empty = 0x1063
    fl_poly = 0x1064
    fl_derived = 0x1065
    vts_ti = 0x1066
    fn_ti = 0x1067
    args_ti = 0x1068

    base_empty = PDB::CodeView::FieldList::BaseClass.new
    base_empty.base_type = empty_ti
    base_empty.offset = FakeNumeric.new(0)

    base_poly = PDB::CodeView::FieldList::BaseClass.new
    base_poly.base_type = poly_base_ti
    base_poly.offset = FakeNumeric.new(0)

    vft_tab = PDB::CodeView::FieldList::VFuncTab.new
    m_base = PDB::CodeView::FieldList::OneMethod.new
    attr_base = PDB::CodeView::FieldAttributes.new
    attr_base.method_kind = :intro_virt
    m_base.attributes = attr_base
    m_base.method_type = fn_ti
    m_base.vtable_offset = 0
    m_base.name = "Tick"

    m_derived = PDB::CodeView::FieldList::OneMethod.new
    attr_derived = PDB::CodeView::FieldAttributes.new
    attr_derived.method_kind = :intro_virt
    m_derived.attributes = attr_derived
    m_derived.method_type = fn_ti
    m_derived.vtable_offset = 4
    m_derived.name = "Draw"

    tpi_map = {
      empty_ti     => FakeTypeRec.new(empty_ti, :class, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_empty, 0, FakeNumeric.new(1), "NonCopyable", nil)),
      poly_base_ti => FakeTypeRec.new(poly_base_ti, :class, FakeClassPayload.new(2, FakeTypeProps.new(false, false), fl_poly, vts_ti, FakeNumeric.new(4), "PolyBase", nil)),
      derived_ti   => FakeTypeRec.new(derived_ti, :class, FakeClassPayload.new(3, FakeTypeProps.new(false, false), fl_derived, vts_ti, FakeNumeric.new(8), "DerivedObj", nil)),
      fn_ti        => FakeTypeRec.new(fn_ti, :procedure, FakeProcPayload.new(0x03, :near_c, args_ti)),
      args_ti      => FakeTypeRec.new(args_ti, :arglist, FakeArgList.new([]))
    }
    field_lists = {
      fl_empty   => [],
      fl_poly    => [vft_tab, m_base],
      fl_derived => [base_empty, base_poly, m_derived]
    }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    vft_pub = PDB::CodeView::SymbolPayloads::Public32.new
    vft_pub.name = "??_7DerivedObj@@6B@"
    vft_pub.segment = 1
    vft_pub.offset = 0x500
    vft_pub.flags = PDB::CodeView::SymbolPayloads::Public32::Flags.new

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, field_lists) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], [FakeSymRec.new(:s_pub32, vft_pub)]) }
    fake_pdb.define_singleton_method(:load_all_modules!) { {} }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    derived = ir[:types].find { |t| t[:id] == derived_ti }
    assert_equal poly_base_ti, derived[:vftable_parent_id]
    assert_equal derived_ti, ir[:publics].first[:vftable_class_id]
  end

  FakeFrameProc = Struct.new(:frame_size)

  def test_ppc_ltcg_dead_this_dead_params_hidden_ret_and_vmx_regs
    mgr_ti     = 0x1070
    mgr_ptr_ti = 0x1071
    vec_ti     = 0x1072
    fl_empty   = 0x1073
    args2_ti   = 0x1074
    args3_ti   = 0x1075
    args1_ti   = 0x1076
    mfn_dead_this_ti = 0x1077
    mfn_dead_mid_ti  = 0x1078
    mfn_hid_ret_ti   = 0x1079
    fn_vmx_ti        = 0x107a

    tpi_map = {
      mgr_ti     => FakeTypeRec.new(mgr_ti, :class, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_empty, 0, FakeNumeric.new(0), "Mgr", nil)),
      mgr_ptr_ti => FakeTypeRec.new(mgr_ptr_ti, :pointer, FakePointerPayload.new(FakePtrAttrs.new(:near32, 4), mgr_ti, 4, false, false)),
      vec_ti     => FakeTypeRec.new(vec_ti, :structure, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_empty, 0, FakeNumeric.new(16), "Vec4", nil)),
      args2_ti   => FakeTypeRec.new(args2_ti, :arglist, FakeArgList.new([0x75, 0x74])), # uint16, int32
      args3_ti   => FakeTypeRec.new(args3_ti, :arglist, FakeArgList.new([0x74, 0x40, 0x74])), # int32, float32, int32
      args1_ti   => FakeTypeRec.new(args1_ti, :arglist, FakeArgList.new([0x74])),
      mfn_dead_this_ti => FakeTypeRec.new(mfn_dead_this_ti, :mfunction, FakeMFuncPayload.new(0x74, mgr_ti, mgr_ptr_ti, :near_c, 0, args2_ti)),
      mfn_dead_mid_ti  => FakeTypeRec.new(mfn_dead_mid_ti, :mfunction, FakeMFuncPayload.new(0x03, mgr_ti, mgr_ptr_ti, :near_c, 0, args3_ti)),
      mfn_hid_ret_ti   => FakeTypeRec.new(mfn_hid_ret_ti, :mfunction, FakeMFuncPayload.new(vec_ti, mgr_ti, mgr_ptr_ti, :near_c, 0, args1_ti)),
      fn_vmx_ti        => FakeTypeRec.new(fn_vmx_ti, :procedure, FakeProcPayload.new(vec_ti, :near_c, args2_ti))
    }
    tpi_map[args2_ti] = FakeTypeRec.new(args2_ti, :arglist, FakeArgList.new([0x75, 0x74]))
    args_vmx_ti = 0x107b
    tpi_map[args_vmx_ti] = FakeTypeRec.new(args_vmx_ti, :arglist, FakeArgList.new([vec_ti, vec_ti]))
    tpi_map[fn_vmx_ti] = FakeTypeRec.new(fn_vmx_ti, :procedure, FakeProcPayload.new(vec_ti, :near_c, args_vmx_ti))

    field_lists = { fl_empty => [] }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    make_proc = lambda do |name, off, tid|
      pr = PDB::CodeView::SymbolPayloads::Proc32.new
      pr.name = name
      pr.segment = 1
      pr.offset = off
      pr.code_size = 0x20
      pr.type_index = tid
      pr
    end
    make_reg = lambda do |name, reg, tid|
      r = PDB::CodeView::SymbolPayloads::Register.new
      r.name = name
      r.register = reg
      r.type_index = tid
      r
    end
    make_rel = lambda do |name, off, tid|
      rr = PDB::CodeView::SymbolPayloads::RegRel32.new
      rr.name = name
      rr.register = 2 # r1
      rr.offset = off
      rr.type_index = tid
      rr
    end

    syms = [
      # 1. Dead `this` at r1 + frame_size(96) + 16 = 112; work_no in r3 (4), room_no in r4 (5); local at r1+64 < 96
      FakeSymRec.new(:s_gproc32, make_proc.call("Mgr::GetWork", 0x100, mfn_dead_this_ti)),
      FakeSymRec.new(:s_frameproc, FakeFrameProc.new(96)),
      FakeSymRec.new(:s_regrel32, make_rel.call("this", 112, mgr_ptr_ti)),
      FakeSymRec.new(:s_regrel32, make_rel.call("local_tmp", 64, 0x74)),
      FakeSymRec.new(:s_register, make_reg.call("work_no", 4, 0x75)),
      FakeSymRec.new(:s_register, make_reg.call("room_no", 5, 0x74)),
      FakeSymRec.new(:s_end, nil),

      # 2. Live `this` in r3, dead middle param (float f) at r1 + frame_size(64) + 16 = 80
      FakeSymRec.new(:s_gproc32, make_proc.call("Mgr::DeadMid", 0x200, mfn_dead_mid_ti)),
      FakeSymRec.new(:s_frameproc, FakeFrameProc.new(64)),
      FakeSymRec.new(:s_register, make_reg.call("this", 4, mgr_ptr_ti)),
      FakeSymRec.new(:s_register, make_reg.call("a", 5, 0x74)),
      FakeSymRec.new(:s_regrel32, make_rel.call("dead_f", 80, 0x40)),
      FakeSymRec.new(:s_register, make_reg.call("b", 6, 0x74)),
      FakeSymRec.new(:s_end, nil),

      # 3. Hidden struct return in r3 -> `this` shifted to r4 (reg 5)
      FakeSymRec.new(:s_gproc32, make_proc.call("Mgr::MakeVec", 0x300, mfn_hid_ret_ti)),
      FakeSymRec.new(:s_frameproc, FakeFrameProc.new(80)),
      FakeSymRec.new(:s_register, make_reg.call("this", 5, mgr_ptr_ti)),
      FakeSymRec.new(:s_register, make_reg.call("kind", 6, 0x74)),
      FakeSymRec.new(:s_end, nil),

      # 4. VMX128 register mapping: 1205 -> v1, 1210 -> v2
      FakeSymRec.new(:s_gproc32, make_proc.call("VecAdd", 0x400, fn_vmx_ti)),
      FakeSymRec.new(:s_frameproc, FakeFrameProc.new(0)),
      FakeSymRec.new(:s_register, make_reg.call("vA", 1205, vec_ti)),
      FakeSymRec.new(:s_register, make_reg.call("vB", 1210, vec_ti)),
      FakeSymRec.new(:s_end, nil)
    ]

    mod = Object.new
    mod.define_singleton_method(:symbols) { syms }
    mod.define_singleton_method(:file_checksums) { nil }
    mod.define_singleton_method(:line_fragments) { [] }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, field_lists) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    by_name = ir[:functions].each_with_object({}) { |f, h| h[f[:name]] = f }

    fn1 = by_name["Mgr::GetWork"]
    assert_equal 96, fn1[:frame_size]
    assert_equal true, fn1[:this_eliminated]
    assert_nil fn1[:this_register]
    assert_equal %w[work_no room_no], fn1[:params].map { |p| p[:name] }
    assert_equal %w[r3 r4], fn1[:params].map { |p| p[:register] }
    assert_equal ["local_tmp"], fn1[:locals].map { |l| l[:name] }

    fn2 = by_name["Mgr::DeadMid"]
    assert_nil fn2[:this_eliminated]
    assert_equal "r3", fn2[:this_register]
    assert_equal 3, fn2[:params].size
    refute fn2[:params][0][:dead]
    assert_equal true, fn2[:params][1][:dead]
    refute fn2[:params][2][:dead]
    assert_equal %w[r4 r5], [fn2[:params][0][:register], fn2[:params][2][:register]]

    fn3 = by_name["Mgr::MakeVec"]
    assert_nil fn3[:this_eliminated]
    assert_equal "r4", fn3[:this_register]
    assert_equal "r5", fn3[:params].first[:register]

    fn4 = by_name["VecAdd"]
    assert_equal %w[v1 v2], fn4[:params].map { |p| p[:register] }
  end

  def test_exports_noreturn_frame_flags_labels_mod_udts_and_constants
    enum_ti  = 0x1080
    fl_enum  = 0x1081
    mod_ti   = 0x1082
    fn_ti    = 0x1083
    args_ti  = 0x1084
    const_ti = 0x1085

    e_val = PDB::CodeView::FieldList::Enumerator.new
    e_val.name = "ONE"
    e_val.value = FakeNumeric.new(1)

    tpi_map = {
      enum_ti  => FakeTypeRec.new(enum_ti, :enum, FakeEnumPayload.new(1, FakeTypeProps.new(false, false), 0x74, fl_enum, "Mode", nil)),
      const_ti => FakeTypeRec.new(const_ti, :modifier, FakeModifier.new(0x74, true, false)),
      args_ti  => FakeTypeRec.new(args_ti, :arglist, FakeArgList.new([])),
      fn_ti    => FakeTypeRec.new(fn_ti, :procedure, FakeProcPayload.new(0x03, :near_c, args_ti)),
      mod_ti   => FakeTypeRec.new(mod_ti, :modifier, FakeModifier.new(0x75, true, false))
    }
    field_lists = { fl_enum => [e_val] }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    proc_flags = PDB::CodeView::SymbolPayloads::Proc32::Flags.new
    proc_flags.never_return = true
    pr = PDB::CodeView::SymbolPayloads::Proc32.new
    pr.name = "FatalLoop"
    pr.segment = 1
    pr.offset = 0x100
    pr.code_size = 0x20
    pr.type_index = fn_ti
    pr.flags = proc_flags

    fp = PDB::CodeView::SymbolPayloads::FrameProc.new
    fp.frame_size = 32
    fp_flags = PDB::CodeView::SymbolPayloads::FrameProc::Flags.new
    fp_flags.naked = true
    fp_flags.has_seh = true
    fp.flags = fp_flags

    lbl_entry = PDB::CodeView::SymbolPayloads::Label32.new
    lbl_entry.name = "EntryDup"
    lbl_entry.segment = 1
    lbl_entry.offset = 0x100

    lbl_dollar = PDB::CodeView::SymbolPayloads::Label32.new
    lbl_dollar.name = "$M123"
    lbl_dollar.segment = 1
    lbl_dollar.offset = 0x108

    lbl_exit = PDB::CodeView::SymbolPayloads::Label32.new
    lbl_exit.name = "Exit"
    lbl_exit.segment = 1
    lbl_exit.offset = 0x110

    lbl_top = PDB::CodeView::SymbolPayloads::Label32.new
    lbl_top.name = "TopTrap"
    lbl_top.segment = 1
    lbl_top.offset = 0x200

    udt_global = PDB::CodeView::SymbolPayloads::UDT.new
    udt_global.name = "SharedAlias"
    udt_global.type_index = mod_ti

    udt_mod_dup = PDB::CodeView::SymbolPayloads::UDT.new
    udt_mod_dup.name = "SharedAlias"
    udt_mod_dup.type_index = mod_ti

    udt_mod_only = PDB::CodeView::SymbolPayloads::UDT.new
    udt_mod_only.name = "ModuleOnlyAlias"
    udt_mod_only.type_index = enum_ti

    c_enum = PDB::CodeView::SymbolPayloads::Constant.new
    c_enum.name = "ONE"
    c_enum.type_index = enum_ti
    c_enum.value = FakeNumeric.new(1)

    c_int = PDB::CodeView::SymbolPayloads::Constant.new
    c_int.name = "NS::MAX_ITEMS"
    c_int.type_index = const_ti
    c_int.value = FakeNumeric.new(64)

    mod = Object.new
    mod.define_singleton_method(:symbols) do
      [
        FakeSymRec.new(:s_gproc32, pr),
        FakeSymRec.new(:s_frameproc, fp),
        FakeSymRec.new(:s_label32, lbl_entry),
        FakeSymRec.new(:s_label32, lbl_dollar),
        FakeSymRec.new(:s_label32, lbl_exit),
        FakeSymRec.new(:s_end, nil),
        FakeSymRec.new(:s_label32, lbl_top),
        FakeSymRec.new(:s_udt, udt_mod_dup),
        FakeSymRec.new(:s_udt, udt_mod_only)
      ]
    end
    mod.define_singleton_method(:file_checksums) { nil }
    mod.define_singleton_method(:line_fragments) { [] }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, field_lists) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:powerpc_x360)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) do
      FakeSymStream.new(
        [FakeSymRec.new(:s_udt, udt_global), FakeSymRec.new(:s_constant, c_enum), FakeSymRec.new(:s_constant, c_int)],
        []
      )
    end
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { nil }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    ir, = PdbGhidra::Exporter.new(fake_pdb, include_lines: false).build_ir
    fn = ir[:functions].first
    assert_equal true, fn[:no_return]
    assert_equal %w[naked has_seh], fn[:frame_flags]
    assert_equal [{ rva: 0x10110, name: "Exit" }], fn[:labels]
    assert_equal [{ rva: 0x10200, name: "TopTrap" }], ir[:labels]
    assert_equal %w[SharedAlias ModuleOnlyAlias], ir[:typedefs].map { |t| t[:name] }
    assert_equal 1, ir[:constants].size
    assert_equal "MAX_ITEMS", ir[:constants].first[:short_name]
    assert_equal ["NS"], ir[:constants].first[:namespace]
    assert_equal 64, ir[:constants].first[:value]
  end

  def test_x64_registers_and_modern_pdb_features_and_streaming
    require "tmpdir"

    cls_ti   = 0x1090
    fl_cls   = 0x1091
    args2_ti = 0x1092
    args1_ti = 0x1093
    fn_ti    = 0x1094
    cs_ti    = 0x1095
    cs_ptr   = 0x1096
    mfunc_id = 0x1097
    func_id  = 0x1098
    str_id   = 0x1099

    tpi_map = {
      cls_ti   => FakeTypeRec.new(cls_ti, :structure, FakeClassPayload.new(0, FakeTypeProps.new(false, false), fl_cls, 0, FakeNumeric.new(16), "Actor", nil)),
      args2_ti => FakeTypeRec.new(args2_ti, :arglist, FakeArgList.new([0x74, 0x75])),
      args1_ti => FakeTypeRec.new(args1_ti, :arglist, FakeArgList.new([0x74])),
      fn_ti    => FakeTypeRec.new(fn_ti, :procedure, FakeProcPayload.new(0x03, :near_c, args2_ti)),
      cs_ti    => FakeTypeRec.new(cs_ti, :procedure, FakeProcPayload.new(0x74, :near_c, args1_ti)),
      cs_ptr   => FakeTypeRec.new(cs_ptr, :pointer, FakePointerPayload.new(FakePtrAttrs.new(:near64, 8), cs_ti, 8, false, false))
    }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    fake_mfunc_id_cls = Struct.new(:parent_type, :function_type, :name)
    fake_func_id_cls = Struct.new(:parent_scope, :function_type, :name)
    ipi_map = {
      str_id   => FakeTypeRec.new(str_id, :string_id, FakeStringId.new(0, "Util")),
      mfunc_id => FakeTypeRec.new(mfunc_id, :mfunc_id, fake_mfunc_id_cls.new(cls_ti, cs_ti, "Tick")),
      func_id  => FakeTypeRec.new(func_id, :func_id, fake_func_id_cls.new(str_id, cs_ti, "Clamp"))
    }
    ipi = Object.new
    ipi.define_singleton_method(:records) { ipi_map.values }
    ipi.define_singleton_method(:[]) { |id| ipi_map[id] }

    pr = PDB::CodeView::SymbolPayloads::Proc32.new
    pr.name = "RunStep"
    pr.segment = 1
    pr.offset = 0x200
    pr.code_size = 0x80
    pr.type_index = fn_ti

    # Parameters & locals via S_LOCAL + S_DEFRANGE_* + post-S_LOCAL S_FRAMEPROC + duplicate S_REGREL32
    loc_p0 = PDB::CodeView::SymbolPayloads::Local.new
    loc_p0.name = "count"
    loc_p0.type_index = 0x74
    loc_p0.flags = 0x1
    dr_p0_later = PDB::CodeView::SymbolPayloads::DefRangeRegister.new
    dr_p0_later.register = 329 # rbx (saved later)
    dr_p0_later.range = PDB::CodeView::SymbolPayloads::LocalVarAddrRange.new.tap do |r|
      r.offset_start = 0x220; r.section_start = 1; r.length = 0x40
    end
    dr_p0_entry = PDB::CodeView::SymbolPayloads::DefRangeRegister.new
    dr_p0_entry.register = 330 # rcx (entry param 0)
    dr_p0_entry.range = PDB::CodeView::SymbolPayloads::LocalVarAddrRange.new.tap do |r|
      r.offset_start = 0x200; r.section_start = 1; r.length = 0x20
    end

    loc_p1 = PDB::CodeView::SymbolPayloads::Local.new
    loc_p1.name = "flags"
    loc_p1.type_index = 0x75
    loc_p1.flags = 0x1
    dr_p1 = PDB::CodeView::SymbolPayloads::DefRangeRegister.new
    dr_p1.register = 331 # rdx
    dr_p1.range = PDB::CodeView::SymbolPayloads::LocalVarAddrRange.new.tap do |r|
      r.offset_start = 0x200; r.section_start = 1; r.length = 0x18
    end

    loc_stk = PDB::CodeView::SymbolPayloads::Local.new
    loc_stk.name = "tmpBuf"
    loc_stk.type_index = cls_ti
    loc_stk.flags = 0x0
    dr_stk = PDB::CodeView::SymbolPayloads::DefRangeFramePointerRelFullScope.new
    dr_stk.offset = 32

    loc_reg = PDB::CodeView::SymbolPayloads::Local.new
    loc_reg.name = "vecReg"
    loc_reg.type_index = 0x40
    loc_reg.flags = 0x0
    dr_reg = PDB::CodeView::SymbolPayloads::DefRangeRegister.new
    dr_reg.register = 194 # xmm0l
    dr_reg.range = PDB::CodeView::SymbolPayloads::LocalVarAddrRange.new.tap do |r|
      r.offset_start = 0x218; r.section_start = 1; r.length = 0x20
    end

    # S_FRAMEPROC appearing *after* S_LOCAL (modern MSVC layout)
    fp = PDB::CodeView::SymbolPayloads::FrameProc.new
    fp.frame_size = 0x30
    fp_flags = PDB::CodeView::SymbolPayloads::FrameProc::Flags.new
    fp_flags.encoded_local_base = 1 # rsp
    fp_flags.encoded_param_base = 1 # rsp
    fp_flags.has_eh = true
    fp_flags.guard_cf = true
    fp.flags = fp_flags

    # Duplicate S_REGREL32 emitted alongside S_LOCAL
    rr_p0 = PDB::CodeView::SymbolPayloads::RegRel32.new
    rr_p0.name = "count"
    rr_p0.register = 335 # rsp
    rr_p0.offset = 0x50
    rr_p0.type_index = 0x74

    rr_stk_dup = PDB::CodeView::SymbolPayloads::RegRel32.new
    rr_stk_dup.name = "tmpBuf"
    rr_stk_dup.register = 335 # rsp
    rr_stk_dup.offset = 32
    rr_stk_dup.type_index = cls_ti

    cs = PDB::CodeView::SymbolPayloads::CallSiteInfo.new
    cs.segment = 1
    cs.offset = 0x230
    cs.type_index = cs_ptr

    ha = PDB::CodeView::SymbolPayloads::HeapAllocSite.new
    ha.call_site_section = 1
    ha.call_site_offset = 0x240
    ha.call_instruction_size = 5
    ha.type_index = cls_ti

    # Nested S_INLINESITE with encoded opcode 1 (code_offset = 0x28)
    inl = PDB::CodeView::SymbolPayloads::InlineSite.new
    inl.parent_offset = 0
    inl.end_offset = 0
    inl.inlinee_id = mfunc_id
    inl.binary_annotations = [1, 0x28, 0].pack("C*")

    fake_inlinee_cls = Struct.new(:inlinee, :file_id, :source_line_num)
    inlinee_sub = Object.new
    inlinee_sub.define_singleton_method(:at_inlinee) do |id|
      id == mfunc_id ? fake_inlinee_cls.new(mfunc_id, 0, 77) : nil
    end

    checksums = Object.new
    checksums.define_singleton_method(:at_offset) { |off| off == 0 ? FakeChecksum.new(10, :none, nil) : nil }
    names = Object.new
    names.define_singleton_method(:string_at) { |off| off == 10 ? "actor.hpp" : nil }

    tls = PDB::CodeView::SymbolPayloads::Data32.new
    tls.name = "g_tlsState"
    tls.segment = 2
    tls.offset = 0x10
    tls.type_index = 0x74

    mod = Object.new
    mod.define_singleton_method(:symbols) do
      [
        FakeSymRec.new(:s_gproc32, pr),
        FakeSymRec.new(:s_local, loc_p0),
        FakeSymRec.new(:s_defrange_register, dr_p0_later),
        FakeSymRec.new(:s_defrange_register, dr_p0_entry),
        FakeSymRec.new(:s_local, loc_p1),
        FakeSymRec.new(:s_defrange_register, dr_p1),
        FakeSymRec.new(:s_local, loc_stk),
        FakeSymRec.new(:s_defrange_framepointer_rel_full_scope, dr_stk),
        FakeSymRec.new(:s_local, loc_reg),
        FakeSymRec.new(:s_defrange_register, dr_reg),
        FakeSymRec.new(:s_inlinesite, inl),
        FakeSymRec.new(:s_inlinesite_end, nil),
        FakeSymRec.new(:s_frameproc, fp),
        FakeSymRec.new(:s_regrel32, rr_p0),
        FakeSymRec.new(:s_regrel32, rr_stk_dup),
        FakeSymRec.new(:s_callsiteinfo, cs),
        FakeSymRec.new(:s_heapallocsite, ha),
        FakeSymRec.new(:s_end, nil)
      ]
    end
    mod.define_singleton_method(:file_checksums) { checksums }
    mod.define_singleton_method(:inlinee_lines) { [inlinee_sub] }
    mod.define_singleton_method(:line_fragments) { [] }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, { fl_cls => [] }) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:ipi_stream) { ipi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:amd64)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([FakeSymRec.new(:s_gthread32, tls)], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { names }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    exporter = PdbGhidra::Exporter.new(fake_pdb, include_reg_locals: true)
    ir, stats = exporter.build_ir
    assert_equal 8, ir[:metadata][:pointer_size]
    assert_equal 1, stats[:call_sites]
    assert_equal 1, stats[:heap_alloc_sites]
    assert_equal 1, stats[:inline_sites]

    fn = ir[:functions].first
    assert_equal "rsp", fn[:frame_local_base]
    assert_equal "rsp", fn[:frame_param_base]
    assert_includes fn[:frame_flags], "has_eh"
    assert_includes fn[:frame_flags], "guard_cf"
    assert_equal %w[count flags], fn[:params].map { |p| p[:name] }
    assert_equal %w[rcx rdx], fn[:params].map { |p| p[:register] }
    assert_equal 0x50, fn[:params][0][:offset]

    # Duplicate S_REGREL32 for tmpBuf was deduplicated; vecReg has first_use_offset=0x18 and reg=xmm0l
    assert_equal %w[tmpBuf vecReg], fn[:locals].map { |l| l[:name] }
    assert_equal({ name: "tmpBuf", type_id: cls_ti, storage: "fp_rel", offset: 32 }, fn[:locals][0])
    assert_equal({ name: "vecReg", type_id: 0x40, storage: "register", register: "xmm0l", first_use_offset: 0x18 }, fn[:locals][1])

    assert_equal [[0x10230, cs_ti]], ir[:call_sites]
    assert_equal [[0x10240, 5, cls_ti]], ir[:heap_alloc_sites]
    assert_equal ["Actor::Tick"], ir[:inlinees]
    assert_equal [[0x10228, 0, 0, 0, 77]], ir[:inline_sites]

    tls_g = ir[:globals].first
    assert_equal "tls_global", tls_g[:scope]
    assert_equal 0x10, tls_g[:tls_offset]
    assert_equal 0, tls_g[:rva]

    Dir.mktmpdir do |dir|
      out_json = File.join(dir, "out.json")
      exporter.export_to_file(out_json)
      parsed = JSON.parse(File.read(out_json))
      assert_equal 1, parsed["schema_version"]
      assert_equal [[0x10230, cs_ti]], parsed["call_sites"]
      assert_equal ["Actor::Tick"], parsed["inlinees"]
    end
  end

  FakeLineObj = Struct.new(:offset, :start_line)

  def test_s_gdata32_vftable_typing_and_icf_line_dedup
    fl_cls  = 0x4001
    cls_ti  = 0x4002
    mfn_ti  = 0x4003
    args_ti = 0x4004
    vts_ti  = 0x4005

    vft_tab = PDB::CodeView::FieldList::VFuncTab.new
    vmethod = PDB::CodeView::FieldList::OneMethod.new
    vattr = PDB::CodeView::FieldAttributes.new
    vattr.method_kind = :intro_virt
    vmethod.attributes = vattr
    vmethod.method_type = mfn_ti
    vmethod.vtable_offset = 0
    vmethod.name = "Draw"

    tpi_map = {
      cls_ti  => FakeTypeRec.new(cls_ti, :class, FakeClassPayload.new(2, FakeTypeProps.new(false, false), fl_cls, vts_ti, FakeNumeric.new(8), "Engine::Renderable", nil)),
      mfn_ti  => FakeTypeRec.new(mfn_ti, :procedure, FakeProcPayload.new(0x03, :near_c, args_ti)),
      args_ti => FakeTypeRec.new(args_ti, :arglist, FakeArgList.new([0x74]))
    }
    tpi = Object.new
    tpi.define_singleton_method(:records) { tpi_map.values }
    tpi.define_singleton_method(:[]) { |id| tpi_map[id] }

    vft_prim = PDB::CodeView::SymbolPayloads::Data32.new
    vft_prim.name = "Engine::Renderable::`vftable'"
    vft_prim.segment = 1
    vft_prim.offset = 0x500
    vft_prim.type_index = 0x74

    vft_sec = PDB::CodeView::SymbolPayloads::Data32.new
    vft_sec.name = "Engine::Renderable::`vftable'{for `Engine::Base'}"
    vft_sec.segment = 1
    vft_sec.offset = 0x520
    vft_sec.type_index = 0x74

    checksums = Object.new
    checksums.define_singleton_method(:at_offset) { |off| off == 0 ? FakeChecksum.new(10, :none, nil) : nil }
    names = Object.new
    names.define_singleton_method(:string_at) { |off| off == 10 ? "render.cpp" : nil }

    frags = [
      FakeLineFrag.new(
        FakeFragHeader.new(1, 0x200, 16),
        [FakeBlock.new(FakeBlockHeader.new(0), [FakeLineObj.new(0, 10), FakeLineObj.new(4, 11)])]
      ),
      FakeLineFrag.new(
        FakeFragHeader.new(1, 0x200, 16),
        [FakeBlock.new(FakeBlockHeader.new(0), [FakeLineObj.new(0, 999)])]
      )
    ]

    mod = Object.new
    mod.define_singleton_method(:symbols) do
      [
        FakeSymRec.new(:s_gdata32, vft_prim),
        FakeSymRec.new(:s_gdata32, vft_sec)
      ]
    end
    mod.define_singleton_method(:file_checksums) { checksums }
    mod.define_singleton_method(:line_fragments) { frags }

    fake_pdb = Object.new
    fake_pdb.define_singleton_method(:resolver) { FakeResolver.new(tpi_map, { fl_cls => [vft_tab, vmethod] }) }
    fake_pdb.define_singleton_method(:tpi_stream) { tpi }
    fake_pdb.define_singleton_method(:dbi_stream) { FakeDbiStream.new(FakeDbiHeader.new(:amd64)) }
    fake_pdb.define_singleton_method(:info_stream) { FakeInfoStream.new(FakeInfoHeader.new(FakeGuid.new("0000"), 1)) }
    fake_pdb.define_singleton_method(:symbol_records) { FakeSymStream.new([], []) }
    fake_pdb.define_singleton_method(:load_all_modules!) { { 0 => mod } }
    fake_pdb.define_singleton_method(:names) { names }
    fake_pdb.define_singleton_method(:omap_from_src) { nil }

    exporter = PdbGhidra::Exporter.new(fake_pdb)
    ir, stats = exporter.build_ir
    assert_equal 2, stats[:line_entries]
    assert_equal [[0x10200, 4, 0, 10], [0x10204, 12, 0, 11]], ir[:line_entries]

    prim_g = ir[:globals].find { |g| g[:name] == "Engine::Renderable::`vftable'" }
    sec_g  = ir[:globals].find { |g| g[:name].include?("{for") }
    assert_equal cls_ti, prim_g[:vftable_class_id]
    assert_nil sec_g[:vftable_class_id]

    Dir.mktmpdir do |dir|
      out_json = File.join(dir, "out.json")
      stream_stats = exporter.export_to_file(out_json)
      assert_equal 2, stream_stats[:line_entries]
      parsed = JSON.parse(File.read(out_json))
      assert_equal [[0x10200, 4, 0, 10], [0x10204, 12, 0, 11]], parsed["line_entries"]
    end
  end
end
