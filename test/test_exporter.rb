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
  FakeArgList = Struct.new(:arg_types)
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
end
