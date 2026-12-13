# frozen_string_literal: true

require "json"
require "set"

module PdbGhidra
  # Exports repaired Microsoft PDB types, vtables, functions, globals, publics,
  # and C13 source/line mappings into a versioned JSON IR for Ghidra.
  class Exporter
    COMPOSITE_KINDS = %i[structure class union interface].freeze
    ANONYMOUS_PREFIXES = %w[<unnamed <anonymous __unnamed].freeze
    HEADER_EXT_RE = /\.(?:h|hpp|hxx|hh|inl|inc)\z/i
    INTEGER_CONSTANT_KINDS = %i[
      int8 uint8 signed_char narrow_char unsigned_char bool8 char8
      short ushort int16_short uint16_short wide_char char16 bool16
      long ulong int32 uint32 hresult char32 bool32
      quad uquad int64 uint64 bool64
    ].freeze

    PPC_REGISTERS = begin
      regs = {}
      (0..31).each { |i| regs[1 + i] = "r#{i}" }
      regs[33] = "cr"
      regs[34] = "xer"
      regs[35] = "lr"
      regs[36] = "ctr"
      (0..31).each { |i| regs[42 + i] = "f#{i}" }
      (0..127).each { |i| regs[1200 + 5 * i] = "v#{i}" }
      regs
    end.freeze

    X86_REGISTERS = {
      17 => "eax", 18 => "ecx", 19 => "edx", 20 => "ebx",
      21 => "esp", 22 => "ebp", 23 => "esi", 24 => "edi"
    }.freeze

    X64_REGISTERS = {
      328 => "rax", 329 => "rcx", 330 => "rdx", 331 => "rbx",
      332 => "rsp", 333 => "rbp", 334 => "rsi", 335 => "rdi",
      336 => "r8",  337 => "r9",  338 => "r10", 339 => "r11",
      340 => "r12", 341 => "r13", 342 => "r14", 343 => "r15"
    }.freeze

    attr_reader :pdb, :resolver

    def initialize(pdb, repair_fieldlists: true, include_lines: true)
      @pdb = pdb
      @resolver = pdb.resolver
      @repair_fieldlists = repair_fieldlists
      @include_lines = include_lines
    end

    def export_to_file(path)
      data, stats = build_ir
      File.binwrite(path, JSON.generate(data))
      stats
    end

    def build_ir
      @resolver.repair_split_fieldlists! if @repair_fieldlists

      machine = @pdb.dbi_stream&.header&.machine&.to_s || "unknown"
      endian = big_endian_machine?(machine) ? "big" : "little"
      pointer_size = infer_pointer_size(machine)

      canonical_map, ordered_tpi_records, opaque_ids = build_canonical_type_index
      ipi_type_sources = collect_ipi_type_sources(canonical_map)
      has_ipi_type_sources = !ipi_type_sources.empty?

      exported_types = []
      seen_type_ids = Set.new
      vftable_count = 0

      ensure_primitive = lambda do |ti|
        return unless ti && ti < PDB::TpiStream::TYPE_INDEX_BEGIN_MIN
        return if seen_type_ids.include?(ti)

        seen_type_ids << ti
        st = PDB::CodeView::SimpleType.new(ti)
        exported_types << {
          id:        ti,
          kind:      "primitive",
          primitive: st.kind.to_s,
          pointer:   st.mode != :direct,
          size:      primitive_size(st, pointer_size)
        }
      end

      # Emit all referenced/useful TPI records in ascending ID order.
      canon = ->(ti) { canonical_id(ti, canonical_map, ensure_primitive) }

      ordered_tpi_records.each do |rec|
        cid = rec.type_index
        next if seen_type_ids.include?(cid)

        entry = build_type_entry(rec, cid, opaque_ids.include?(cid), canon, pointer_size)
        next unless entry

        seen_type_ids << cid
        vftable_count += 1 if entry[:vftable_slots] && !entry[:vftable_slots].empty?
        exported_types << entry
      end

      functions, thunks, mod_globals, mod_udts, mod_constants, top_labels, c13_type_sources = collect_modules(
        machine, canon, canonical_map, collect_type_sources: !has_ipi_type_sources
      )
      typedefs = collect_typedefs(canon, seen_type_ids, mod_udts)
      type_sources = has_ipi_type_sources ? ipi_type_sources : c13_type_sources
      type_source_count = attach_type_sources(exported_types, type_sources)
      globals = collect_globals(mod_globals, canon)
      constants = collect_constants(mod_constants, canon)

      covered_rvas = Set.new
      functions.each { |f| covered_rvas << f[:rva] }
      thunks.each { |t| covered_rvas << t[:rva] }
      globals.each { |g| covered_rvas << g[:rva] }

      vftable_class_map = build_vftable_class_map(exported_types)
      publics = collect_publics(covered_rvas, vftable_class_map)

      source_files, line_entries = if @include_lines
                                     collect_lines
                                   else
                                     [[], []]
                                   end

      info_hdr = @pdb.info_stream&.header
      ir = {
        schema_version: PdbGhidra::IR_SCHEMA_VERSION,
        metadata:       {
          machine:              machine,
          endian:               endian,
          pointer_size:         pointer_size,
          guid:                 info_hdr&.guid&.to_s,
          age:                  info_hdr&.age,
          has_ipi_type_sources: has_ipi_type_sources
        },
        types:          exported_types,
        typedefs:       typedefs,
        constants:      constants,
        functions:      functions,
        thunks:         thunks,
        globals:        globals,
        publics:        publics,
        labels:         top_labels,
        source_files:   source_files,
        line_entries:   line_entries
      }

      stats = {
        types:        exported_types.size,
        type_sources: type_source_count,
        vftables:     vftable_count,
        typedefs:     typedefs.size,
        constants:    constants.size,
        functions:    functions.size,
        thunks:       thunks.size,
        globals:      globals.size,
        publics:      publics.size,
        labels:       top_labels.size,
        source_files: source_files.size,
        line_entries: line_entries.size
      }

      [ir, stats]
    end

    # Splits a C++ qualified name into [namespace_parts, short_name] without
    # splitting inside template `<...>` or parameter `(...)` lists.
    def self.split_cpp_name(full_name)
      str = full_name.to_s
      return [[], ""] if str.empty?

      angle = 0
      paren = 0
      parts = []
      seg_start = 0
      i = 0
      len = str.bytesize

      while i < len
        ch = str.getbyte(i)
        case ch
        when 60 # '<'
          unless operator_token_at?(str, i)
            angle += 1
          end
        when 62 # '>'
          prev = i.positive? ? str.getbyte(i - 1) : 0
          if prev != 45 && !operator_token_at?(str, i) && angle.positive?
            angle -= 1
          end
        when 40 # '('
          paren += 1 unless operator_token_at?(str, i)
        when 41 # ')'
          paren -= 1 if paren.positive? && !operator_token_at?(str, i)
        when 58 # ':'
          if angle.zero? && paren.zero? && i + 1 < len && str.getbyte(i + 1) == 58
            parts << str.byteslice(seg_start, i - seg_start)
            i += 2
            seg_start = i
            next
          end
        end
        i += 1
      end

      short = str.byteslice(seg_start, len - seg_start)
      parts.reject!(&:empty?)
      [parts, short]
    end

    def self.operator_token_at?(str, idx)
      # Avoid counting '<', '>', '(', ')' inside `operator<</>>/<=/->/()` as nesting
      prefix_start = [0, idx - 10].max
      slice = str.byteslice(prefix_start, idx - prefix_start + 2)
      slice&.include?("operator") && !slice.match?(/operator\s*[^a-zA-Z0-9_]*\s*\(/)
    end

    def self.anonymous_short_name?(short)
      short.empty? || ANONYMOUS_PREFIXES.any? { |p| short.start_with?(p) }
    end

    private

    def big_endian_machine?(machine)
      machine.start_with?("powerpc")
    end

    def infer_pointer_size(machine)
      return 8 if machine.include?("amd64") || machine.include?("arm64") || machine.include?("ia64")

      tpi = @pdb.tpi_stream
      if tpi
        tpi.records.each do |rec|
          next unless rec.kind == :pointer && rec.payload

          sz = rec.payload.size
          return sz if sz == 4 || sz == 8
        end
      end
      4
    end

    def primitive_size(st, pointer_size)
      return pointer_size unless st.mode == :direct

      case st.kind
      when :void, :none then 0
      when :int8, :uint8, :signed_char, :narrow_char, :unsigned_char, :bool8, :char8 then 1
      when :short, :ushort, :int16_short, :uint16_short, :wide_char, :char16, :bool16 then 2
      when :long, :ulong, :int32, :uint32, :float32, :float32_pp, :hresult, :char32, :bool32 then 4
      when :float48 then 6
      when :quad, :uquad, :int64, :uint64, :float64, :bool64, :complex32 then 8
      when :float80 then 10
      when :int128, :uint128, :oct, :uoct, :float128, :bool128, :complex64 then 16
      when :complex80 then 20
      when :complex128 then 32
      else 4
      end
    end

    def canonical_group_key(rec)
      p = rec.payload
      if rec.kind == :enum
        uname = p.has_unique_name? && p.unique_name ? p.unique_name : ""
        rname = p.name.to_s
        if uname.empty? && self.class.anonymous_short_name?(rname.split("::").last.to_s)
          return [:enum, rec.type_index]
        end
        return [:enum, uname.empty? ? rname : uname]
      end

      kind_group = rec.kind == :union ? :union : :struct
      uname = p.has_unique_name? && p.unique_name ? p.unique_name : ""
      rname = p.name.to_s
      short = rname.split("::").last.to_s
      if uname.empty? && self.class.anonymous_short_name?(short)
        return [kind_group, rec.type_index]
      end

      [kind_group, uname.empty? ? rname : uname]
    end

    def record_score(rec)
      p = rec.payload
      if rec.kind == :enum
        p.enumerator_count
      else
        (p.member_count << 32) | p.byte_size.value
      end
    end

    def build_canonical_type_index
      tpi = @pdb.tpi_stream
      return [{}, [], Set.new] unless tpi

      best_defs = {}
      fwd_refs = {}
      canonical_map = {}

      tpi.records.each do |rec|
        next unless rec.kind == :enum || COMPOSITE_KINDS.include?(rec.kind)
        p = rec.payload
        next unless p

        gkey = canonical_group_key(rec)
        if p.forward_ref?
          fwd_refs[gkey] ||= rec
        else
          prev = best_defs[gkey]
          best_defs[gkey] = rec if prev.nil? || record_score(rec) > record_score(prev)
        end
      end

      opaque_ids = Set.new
      tpi.records.each do |rec|
        next unless rec.kind == :enum || COMPOSITE_KINDS.include?(rec.kind)
        p = rec.payload
        next unless p

        gkey = canonical_group_key(rec)
        target = best_defs[gkey]
        if target
          canonical_map[rec.type_index] = target.type_index
        else
          fwd = fwd_refs[gkey]
          canonical_map[rec.type_index] = fwd.type_index
          opaque_ids << fwd.type_index
        end
      end

      # Build ordered list excluding superseded duplicates/forward refs and internal helper records
      ordered = []
      seen_canon = Set.new
      tpi.records.each do |rec|
        next if %i[fieldlist methodlist arglist vtshape].include?(rec.kind)

        cid = canonical_map[rec.type_index] || rec.type_index
        next unless cid == rec.type_index
        next if seen_canon.include?(cid)

        seen_canon << cid
        ordered << rec
      end

      [canonical_map, ordered, opaque_ids]
    end

    def canonical_id(ti, canonical_map, ensure_primitive)
      return nil if ti.nil? || ti.zero?
      if ti < PDB::TpiStream::TYPE_INDEX_BEGIN_MIN
        ensure_primitive.call(ti)
        return ti
      end

      canonical_map[ti] || ti
    end

    def build_type_entry(rec, cid, is_opaque, canon, pointer_size)
      p = rec.payload
      return nil unless p

      case rec.kind
      when :pointer
        attr = p.attributes
        {
          id:           cid,
          kind:         "pointer",
          pointer_mode: attr.pointer_mode.to_s,
          pointee_id:   canon.call(p.pointee_type),
          size:         p.size.positive? ? p.size : pointer_size,
          const:        p.const?,
          volatile:     p.volatile?
        }
      when :modifier
        {
          id:        cid,
          kind:      "modifier",
          target_id: canon.call(p.modified_type),
          const:     p.const?,
          volatile:  p.volatile?
        }
      when :array
        {
          id:         cid,
          kind:       "array",
          target_id:  canon.call(p.element_type),
          size:       p.byte_size.value,
          name:       p.name.to_s
        }
      when :enum
        raw_name = p.name.to_s
        ns, short = self.class.split_cpp_name(raw_name)
        anon = self.class.anonymous_short_name?(short)
        short = format("_anon_enum_0x%x", cid) if anon
        enums = []
        unless p.forward_ref? || p.field_list.zero?
          @resolver.flatten_field_list(p.field_list).each do |e|
            next unless e.is_a?(PDB::CodeView::FieldList::Enumerator)

            enums << { name: e.name.to_s, value: e.value.value }
          end
        end
        {
          id:          cid,
          kind:        "enum",
          name:        raw_name,
          short_name:  short,
          namespace:   ns,
          anonymous:   anon,
          forward_ref: is_opaque,
          target_id:   canon.call(p.underlying_type),
          enumerators: enums
        }
      when *COMPOSITE_KINDS
        build_composite_entry(rec, cid, is_opaque, canon, pointer_size)
      when :procedure
        raw_args, varargs = extract_arglist(p.arg_list_type)
        arg_ids = raw_args.map { |ati| canon.call(ati) }
        entry = {
          id:                 cid,
          kind:               "procedure",
          return_type_id:     canon.call(p.return_type),
          calling_convention: p.calling_convention.to_s,
          arg_type_ids:       arg_ids
        }
        entry[:varargs] = true if varargs
        entry
      when :mfunction
        raw_args, varargs = extract_arglist(p.arg_list_type)
        arg_ids = raw_args.map { |ati| canon.call(ati) }
        entry = {
          id:                 cid,
          kind:               "mfunction",
          return_type_id:     canon.call(p.return_type),
          class_type_id:      canon.call(p.class_type),
          this_type_id:       p.this_type.zero? ? nil : canon.call(p.this_type),
          calling_convention: p.calling_convention.to_s,
          this_adjustment:    p.this_pointer_adjustment,
          arg_type_ids:       arg_ids
        }
        entry[:varargs] = true if varargs
        entry
      when :bitfield
        # Bitfields are inlined directly on parent struct/union fields.
        canon.call(p.underlying_type)
        nil
      end
    end

    def build_composite_entry(rec, cid, is_opaque, canon, pointer_size)
      p = rec.payload
      raw_name = p.name.to_s
      ns, short = self.class.split_cpp_name(raw_name)
      anon = self.class.anonymous_short_name?(short)
      kind_str = case rec.kind
                 when :structure then "struct"
                 when :union     then "union"
                 else rec.kind.to_s
                 end
      if anon
        short = format("_anon_%s_0x%x", rec.kind == :union ? "union" : "struct", cid)
      end

      bases = []
      fields = []
      vftable_offset = nil
      vftable_slots = []
      vftable_parent_id = nil

      unless p.forward_ref? || p.field_list.zero?
        fl_entries = @resolver.flatten_field_list(p.field_list)
        vt_entries = {}

        fl_entries.each do |e|
          case e
          when PDB::CodeView::FieldList::BaseClass
            bases << {
              type_id: canon.call(e.base_type),
              offset:  e.offset.value,
              virtual: false
            }
          when PDB::CodeView::FieldList::VirtualBaseClass
            bases << {
              type_id:          canon.call(e.base_type),
              vbptr_offset:     e.vbptr_offset.value,
              vbtable_index:    e.vtable_index.value,
              virtual:          true
            }
          when PDB::CodeView::FieldList::VFuncTab
            vftable_offset ||= 0
          when PDB::CodeView::FieldList::VFuncOff
            vftable_offset ||= e.offset
          when PDB::CodeView::FieldList::DataMember
            mtype = e.member_type
            tpi_rec = @pdb.tpi_stream[mtype] if mtype >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN
            if tpi_rec && tpi_rec.kind == :bitfield
              bf = tpi_rec.payload
              fields << {
                name:     e.name.to_s,
                offset:   e.offset.value,
                type_id:  nil,
                bitfield: {
                  base_type_id: canon.call(bf.underlying_type),
                  bit_offset:   bf.position,
                  bit_size:     bf.length
                }
              }
            else
              fields << {
                name:    e.name.to_s,
                offset:  e.offset.value,
                type_id: canon.call(mtype)
              }
            end
          when PDB::CodeView::FieldList::OneMethod
            if e.introducing_virtual? && e.vtable_offset
              idx = e.vtable_offset / pointer_size
              vt_entries[idx] ||= {
                offset:  e.vtable_offset,
                name:    e.name.to_s,
                type_id: canon.call(e.method_type)
              }
            end
          when PDB::CodeView::FieldList::OverloadedMethod
            ml_rec = @pdb.tpi_stream[e.method_list]
            if ml_rec && ml_rec.kind == :methodlist
              mname = e.name.to_s
              ml_rec.payload.entries.each do |me|
                next unless me.introducing_virtual? && me.vtable_offset

                idx = me.vtable_offset / pointer_size
                vt_entries[idx] ||= {
                  offset:  me.vtable_offset,
                  name:    mname,
                  type_id: canon.call(me.method_type)
                }
              end
            end
          end
        end

        if p.respond_to?(:vtable_shape) && !p.vtable_shape.zero? && !vt_entries.empty?
          vftable_offset ||= 0
          zero_direct_bases = bases.select { |b| !b[:virtual] && b[:offset].zero? }
          candidate_bases = zero_direct_bases.empty? ? bases.reject { |b| b[:virtual] } : zero_direct_bases
          candidate_bases.each do |db|
            base_def = @resolver.resolve_full_definition(db[:type_id])
            bp = base_def&.payload
            if bp && bp.respond_to?(:vtable_shape) && !bp.vtable_shape.zero?
              vftable_parent_id = canon.call(base_def.type_index)
              break
            end
          end
          vftable_slots = vt_entries.keys.sort.map { |idx| vt_entries[idx] }
        end
      end

      entry = {
        id:          cid,
        kind:        kind_str,
        name:        raw_name,
        short_name:  short,
        namespace:   ns,
        anonymous:   anon,
        forward_ref: is_opaque,
        size:        p.byte_size.value,
        fields:      fields
      }
      entry[:bases] = bases unless bases.empty?
      entry[:vftable_offset] = vftable_offset unless vftable_offset.nil?
      entry[:vftable_parent_id] = vftable_parent_id unless vftable_parent_id.nil?
      entry[:vftable_slots] = vftable_slots unless vftable_slots.empty?
      entry
    end

    def extract_arglist(arglist_ti)
      return [[], false] if arglist_ti.nil? || arglist_ti.zero?

      rec = @pdb.tpi_stream[arglist_ti]
      return [[], false] unless rec && rec.kind == :arglist

      types = rec.payload.arg_types
      if !types.empty? && types.last.zero?
        [types[0...-1], true]
      else
        [types, false]
      end
    end

    def collect_typedefs(canon, seen_type_ids, mod_udts = [])
      sym_stream = @pdb.symbol_records
      return [] if sym_stream.nil? && mod_udts.empty?

      seen = Set.new
      result = []
      ingest = lambda do |sym|
        p = sym.payload
        return unless p

        name = p.name.to_s
        return if name.empty?

        tid = canon.call(p.type_index)
        return unless tid

        # Skip redundant typedefs identical to the target record's own name (classic C++ PDB S_UDT)
        trec = tid >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN ? @pdb.tpi_stream[tid] : nil
        return if trec && trec.payload.respond_to?(:name) && trec.payload.name.to_s == name

        key = [name, tid]
        return if seen.include?(key)

        seen << key
        ns, short = self.class.split_cpp_name(name)
        result << {
          name:       name,
          short_name: short,
          namespace:  ns,
          target_id:  tid
        }
      end

      sym_stream&.records&.each { |sym| ingest.call(sym) if sym.kind == :s_udt }
      mod_udts.each { |sym| ingest.call(sym) }
      result
    end

    def integer_constant_type?(ti)
      tpi = @pdb.tpi_stream
      seen = Set.new
      cur = ti
      while cur && cur >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN && !seen.include?(cur)
        seen << cur
        rec = tpi ? tpi[cur] : nil
        return false unless rec && rec.kind == :modifier && rec.payload

        cur = rec.payload.modified_type
      end
      return false unless cur && cur < PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      st = PDB::CodeView::SimpleType.new(cur)
      st.mode == :direct && INTEGER_CONSTANT_KINDS.include?(st.kind)
    end

    def collect_constants(mod_constants, canon)
      sym_stream = @pdb.symbol_records
      tpi = @pdb.tpi_stream
      enum_tis = Set.new
      tpi&.records&.each { |rec| enum_tis << rec.type_index if rec.kind == :enum }

      seen = Set.new
      result = []
      ingest = lambda do |sym|
        p = sym.payload
        return unless p

        name = p.name.to_s
        return if name.empty?

        ti = p.type_index
        return if enum_tis.include?(ti) || !integer_constant_type?(ti)

        raw_val = p.value
        val = raw_val.respond_to?(:value) ? raw_val.value : raw_val
        return unless val.is_a?(Integer)

        key = [name, val]
        return if seen.include?(key)

        seen << key
        ns, short = self.class.split_cpp_name(name)
        result << {
          name:       name,
          short_name: short,
          namespace:  ns,
          value:      val,
          type_id:    canon.call(ti)
        }
      end

      sym_stream&.records&.each { |sym| ingest.call(sym) if sym.kind == :s_constant }
      mod_constants.each { |sym| ingest.call(sym) }
      result
    end

    def collect_globals(mod_globals, canon)
      by_key = {}
      ingest = lambda do |sym, scope|
        p = sym.payload
        return unless p

        rva = @resolver.segment_offset_to_rva(p.segment, p.offset)
        return unless rva && rva.positive?

        name = p.name.to_s
        return if name.empty?

        key = [rva, name]
        return if by_key.key?(key)

        ns, short = self.class.split_cpp_name(name)
        by_key[key] = {
          rva:        rva,
          name:       name,
          short_name: short,
          namespace:  ns,
          scope:      scope,
          type_id:    canon.call(p.type_index)
        }
      end

      if (sym_stream = @pdb.symbol_records)
        sym_stream.records.each do |sym|
          case sym.kind
          when :s_gdata32 then ingest.call(sym, "global")
          when :s_ldata32 then ingest.call(sym, "local")
          end
        end
      end

      mod_globals.each do |sym|
        scope = sym.kind == :s_gdata32 ? "global" : "local"
        ingest.call(sym, scope)
      end

      by_key.values.sort_by { |g| g[:rva] }
    end

    def build_vftable_class_map(exported_types)
      by_id = {}
      exported_types.each do |t|
        next unless %w[struct class interface].include?(t[:kind])

        by_id[t[:id]] = t
      end

      # Walk primary direct offset-0 base chain when a derived class overrides virtuals without adding new slots.
      effective_vft = {}
      by_id.each_key do |tid|
        resolve_effective_vft(tid, by_id, effective_vft, Set.new)
      end

      map = {}
      by_id.each do |tid, td|
        vft_id = effective_vft[tid]
        next unless vft_id && td[:name] && !td[:name].empty?

        map[td[:name]] ||= vft_id
      end
      map
    end

    def resolve_effective_vft(tid, by_id, effective_vft, visiting)
      return effective_vft[tid] if effective_vft.key?(tid)
      return nil if tid.nil? || visiting.include?(tid)

      td = by_id[tid]
      return nil unless td

      if td[:vftable_slots] && !td[:vftable_slots].empty?
        effective_vft[tid] = tid
        return tid
      end

      visiting.add(tid)
      begin
        if td[:vftable_parent_id]
          res = resolve_effective_vft(td[:vftable_parent_id], by_id, effective_vft, visiting)
          return effective_vft[tid] = res if res
        end
        zero_bases = (td[:bases] || []).select { |b| !b[:virtual] && b[:offset].zero? }
        zero_bases.each do |b|
          res = resolve_effective_vft(b[:type_id], by_id, effective_vft, visiting)
          return effective_vft[tid] = res if res
        end
      ensure
        visiting.delete(tid)
      end
      nil
    end

    def collect_publics(covered_rvas, vftable_class_map)
      sym_stream = @pdb.symbol_records
      return [] unless sym_stream

      seen_rvas = Set.new
      result = []
      sym_stream.publics.each do |sym|
        p = sym.payload
        next unless p

        rva = @resolver.segment_offset_to_rva(p.segment, p.offset)
        next unless rva && rva.positive?
        next if covered_rvas.include?(rva) || seen_rvas.include?(rva)

        name = p.name.to_s
        next if name.empty?

        seen_rvas << rva
        ns, short = self.class.split_cpp_name(name)
        entry = {
          rva:         rva,
          name:        name,
          short_name:  short,
          namespace:   ns,
          is_code:     p.code?,
          is_function: p.function?
        }
        if name =~ /\A\?\?_7([^@]+(?:@[^@]+)*)@@6B@\z/
          cls_name = Regexp.last_match(1).split("@").reverse.join("::")
          vft_cid = vftable_class_map[cls_name]
          entry[:vftable_class_id] = vft_cid if vft_cid
        end
        result << entry
      end
      result.sort_by { |pub| pub[:rva] }
    end

    def collect_modules(machine, canon, canonical_map, collect_type_sources: false)
      functions = {}
      thunks = {}
      mod_globals = []
      mod_udts = []
      mod_constants = []
      top_labels_raw = []
      class_file_counts = collect_type_sources ? Hash.new { |h, k| h[k] = Hash.new(0) } : nil
      names = collect_type_sources ? @pdb.names : nil

      @pdb.load_all_modules!.each_value do |mod|
        next unless mod

        frag_files = collect_type_sources ? build_module_frag_files(mod, names) : nil
        cur_proc = nil
        cur_frame_size = nil
        cur_frame_flags = nil
        depth = 0
        proc_vars = []
        proc_labels = []

        mod.symbols.each do |sym|
          case sym.kind
          when :s_gproc32, :s_lproc32, :s_gproc32_id, :s_lproc32_id
            if cur_proc.nil?
              cur_proc = sym
              cur_frame_size = nil
              cur_frame_flags = nil
              depth = 1
              proc_vars = []
              proc_labels = []
            else
              depth += 1
            end
          when :s_frameproc
            if cur_proc && depth == 1 && sym.payload
              cur_frame_size = sym.payload.frame_size
              cur_frame_flags = extract_frame_flags(sym.payload)
            end
          when :s_thunk32
            if cur_proc
              depth += 1
            else
              emit_thunk(sym, thunks)
              depth = 1
            end
          when :s_block32, :s_with32, :s_inlinesite, :s_inlinesite2,
               :s_manslot, :s_sepcode
            depth += 1 if cur_proc || depth.positive?
          when :s_end, :s_inlinesite_end
            if cur_proc
              depth -= 1
              if depth <= 0
                emit_proc(cur_proc, proc_vars, cur_frame_size, cur_frame_flags, proc_labels, machine, canon, functions)
                record_proc_class_file(cur_proc, canonical_map, frag_files, class_file_counts) if collect_type_sources
                cur_proc = nil
                cur_frame_size = nil
                cur_frame_flags = nil
                proc_vars = []
                proc_labels = []
                depth = 0
              end
            elsif depth.positive?
              depth -= 1
            end
          when :s_register
            if cur_proc && depth == 1
              p = sym.payload
              proc_vars << {
                name:     p.name.to_s,
                type_id:  canon.call(p.type_index),
                storage:  "register",
                register: map_register(machine, p.register)
              }
            end
          when :s_regrel32
            if cur_proc && depth == 1
              p = sym.payload
              proc_vars << {
                name:     p.name.to_s,
                type_id:  canon.call(p.type_index),
                storage:  "stack",
                register: map_register(machine, p.register),
                offset:   p.offset
              }
            end
          when :s_bprel32
            if cur_proc && depth == 1
              p = sym.payload
              proc_vars << {
                name:    p.name.to_s,
                type_id: canon.call(p.type_index),
                storage: "bprel",
                offset:  p.offset
              }
            end
          when :s_label32
            p = sym.payload
            if p
              lname = p.name.to_s
              if !lname.empty? && !lname.start_with?("$")
                rva = @resolver.segment_offset_to_rva(p.segment, p.offset)
                if rva && rva.positive?
                  target = cur_proc ? proc_labels : top_labels_raw
                  target << { rva: rva, name: lname }
                end
              end
            end
          when :s_gdata32, :s_ldata32
            mod_globals << sym
          when :s_udt
            mod_udts << sym
          when :s_constant
            mod_constants << sym
          end
        end

        if cur_proc
          emit_proc(cur_proc, proc_vars, cur_frame_size, cur_frame_flags, proc_labels, machine, canon, functions)
          record_proc_class_file(cur_proc, canonical_map, frag_files, class_file_counts) if collect_type_sources
        end
      end

      thunks.reject! { |rva, _| functions.key?(rva) }
      seen_top = Set.new
      top_labels = []
      top_labels_raw.each do |l|
        key = [l[:rva], l[:name]]
        next if seen_top.include?(key)

        seen_top << key
        top_labels << l
      end
      top_labels.sort_by! { |l| [l[:rva], l[:name]] }
      c13_sources = collect_type_sources ? finalize_c13_type_sources(class_file_counts) : {}
      [functions.values.sort_by { |f| f[:rva] }, thunks.values.sort_by { |t| t[:rva] }, mod_globals, mod_udts, mod_constants, top_labels, c13_sources]
    end

    def build_module_frag_files(mod, names)
      return {} unless names && mod.respond_to?(:line_fragments)

      checksums = mod.file_checksums
      return {} unless checksums

      frag_files = {}
      mod.line_fragments.each do |frag|
        key = [frag.header.reloc_segment, frag.header.reloc_offset]
        next if frag_files.key?(key)

        blk = frag.blocks.first
        next unless blk

        chk = checksums.at_offset(blk.header.file_checksum_offset)
        raw_path = chk ? names.string_at(chk.file_name_offset) : nil
        frag_files[key] = raw_path if raw_path && !raw_path.empty?
      end
      frag_files
    end

    def record_proc_class_file(sym, canonical_map, frag_files, class_file_counts)
      p = sym.payload
      return unless p

      rec = @pdb.tpi_stream[p.type_index]
      return unless rec && rec.kind == :mfunction && rec.payload

      ct = rec.payload.class_type
      return if ct.nil? || ct.zero?

      fname = frag_files[[p.segment, p.offset]]
      return unless fname

      cid = canonical_map[ct] || ct
      class_file_counts[cid][fname] += 1
    end

    def finalize_c13_type_sources(class_file_counts)
      sources = {}
      class_file_counts.each do |cid, counts|
        headers, others = counts.partition { |fn, _| HEADER_EXT_RE.match?(fn) }
        pool = headers.empty? ? others : headers
        chosen, = pool.max_by { |fn, cnt| [cnt, -fn.downcase.length, fn.downcase] }
        next unless chosen

        sources[cid] = { file: chosen, line: nil, origin: "method_c13" }
      end
      sources
    end

    def collect_ipi_type_sources(canonical_map)
      ipi = @pdb.respond_to?(:ipi_stream) ? @pdb.ipi_stream : nil
      return {} unless ipi

      names = @pdb.respond_to?(:names) ? @pdb.names : nil
      sources = {}

      ipi.records.each do |rec|
        p = rec.payload
        next unless p && (rec.kind == :udt_mod_src_line || rec.kind == :udt_src_line)

        cid = canonical_map[p.udt_type] || p.udt_type
        existing = sources[cid]
        next if existing && existing[:is_header]

        raw_path = resolve_ipi_source_path(ipi, names, p.source_file_id, names_first: rec.kind == :udt_mod_src_line)
        next if raw_path.nil? || raw_path.empty?

        is_hdr = HEADER_EXT_RE.match?(raw_path)
        next if existing && !is_hdr

        sources[cid] = {
          file:      raw_path,
          line:      p.line_number,
          origin:    "ipi",
          is_header: is_hdr
        }
      end

      sources
    end

    def resolve_ipi_source_path(ipi, names, sfid, names_first:)
      if names_first
        path = names ? names.string_at(sfid) : nil
        return path unless path.nil? || path.empty?

        srec = ipi[sfid]
        return srec.payload.text.to_s if srec && srec.kind == :string_id && srec.payload
      else
        srec = ipi[sfid]
        path = srec && srec.kind == :string_id && srec.payload ? srec.payload.text.to_s : nil
        return path unless path.nil? || path.empty?

        return names.string_at(sfid) if names
      end
      nil
    end

    def attach_type_sources(exported_types, type_sources)
      return 0 if type_sources.empty?

      attached = 0
      exported_types.each do |entry|
        next unless %w[enum struct class interface union].include?(entry[:kind])

        src = type_sources[entry[:id]]
        next unless src

        entry[:source_file] = src[:file]
        entry[:source_line] = src[:line] if src[:origin] == "ipi" && src[:line]&.positive?
        entry[:source_origin] = src[:origin]
        attached += 1
      end
      attached
    end

    def emit_thunk(sym, thunks)
      p = sym.payload
      return unless p

      rva = @resolver.segment_offset_to_rva(p.segment, p.offset)
      return unless rva && rva.positive?

      name = p.name.to_s
      ns, short = self.class.split_cpp_name(name)
      thunks[rva] ||= {
        rva:        rva,
        size:       p.length,
        name:       name,
        short_name: short,
        namespace:  ns,
        ordinal:    p.ordinal.to_s
      }
    end

    def extract_frame_flags(fp)
      fl = fp.respond_to?(:flags) ? fp.flags : nil
      return nil unless fl

      out = []
      out << "naked" if fl.respond_to?(:naked) && fl.naked
      out << "has_seh" if fl.respond_to?(:has_seh) && fl.has_seh
      out << "has_alloca" if fl.respond_to?(:has_alloca) && fl.has_alloca
      out << "gs_check" if fl.respond_to?(:gs_check) && fl.gs_check
      out.empty? ? nil : out
    end

    def emit_proc(sym, vars, frame_size, frame_flags, proc_labels, machine, canon, functions)
      p = sym.payload
      return unless p

      rva = @resolver.segment_offset_to_rva(p.segment, p.offset)
      return unless rva && rva.positive?

      name = p.name.to_s
      ns, short = self.class.split_cpp_name(name)
      sig_tid = canon.call(p.type_index)

      params, locals, this_eliminated, this_register = partition_proc_vars(vars, sig_tid, frame_size, machine, canon)

      entry = {
        rva:        rva,
        size:       p.code_size,
        name:       name,
        short_name: short,
        namespace:  ns,
        scope:      (sym.kind == :s_gproc32 || sym.kind == :s_gproc32_id) ? "global" : "local",
        type_id:    sig_tid
      }
      entry[:frame_size] = frame_size if frame_size
      entry[:frame_flags] = frame_flags if frame_flags && !frame_flags.empty?
      entry[:no_return] = true if p.respond_to?(:flags) && p.flags&.respond_to?(:never_return) && p.flags.never_return
      entry[:this_eliminated] = true if this_eliminated
      entry[:this_register] = this_register if this_register
      entry[:params] = params unless params.empty?
      entry[:locals] = locals unless locals.empty?

      unless proc_labels.empty?
        seen_lbl = Set.new
        labels = []
        proc_labels.each do |l|
          next if l[:rva] == rva
          key = [l[:rva], l[:name]]
          next if seen_lbl.include?(key)

          seen_lbl << key
          labels << l
        end
        unless labels.empty?
          labels.sort_by! { |l| [l[:rva], l[:name]] }
          entry[:labels] = labels
        end
      end

      prev = functions[rva]
      if prev.nil? || (entry[:scope] == "global" && prev[:scope] != "global")
        functions[rva] = entry
      end
    end

    def partition_proc_vars(vars, sig_tid, frame_size, machine, canon)
      return [[], vars, false, nil] unless sig_tid && sig_tid >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      rec = @pdb.tpi_stream[sig_tid]
      return [[], vars, false, nil] unless rec && (rec.kind == :procedure || rec.kind == :mfunction)

      raw_args, varargs = extract_arglist(rec.payload.arg_list_type)
      arg_types = raw_args.map { |ti| canon.call(ti) }
      is_method = rec.kind == :mfunction && rec.payload.this_type != 0
      ppc = machine.start_with?("powerpc")

      candidates = vars.map do |v|
        dup_v = v.dup
        if ppc && frame_size && dup_v[:storage] == "stack" && dup_v[:register] == "r1" && dup_v[:offset] == frame_size + 16
          dup_v[:dead] = true
        end
        dup_v
      end

      this_var = nil
      if is_method && !candidates.empty?
        first_idx = candidates.index { |v| v[:name] == "this" }
        this_var = candidates.delete_at(first_idx) if first_idx
      end

      this_eliminated = is_method && ppc && (
        (this_var && this_var[:dead]) ||
        (this_var.nil? && candidates.any? { |v| v[:storage] == "register" && v[:register] == "r3" })
      )
      this_register = (this_var && this_var[:storage] == "register" && this_var[:register]) ? this_var[:register] : nil

      params = Array.new(arg_types.size)
      used = Set.new
      arg_types.each_with_index do |expected_tid, i|
        match_idx = candidates.each_with_index do |v, ci|
          next if used.include?(ci)
          next unless param_candidate?(v, machine, frame_size)

          break ci if v[:type_id] == expected_tid
        end
        if !match_idx.is_a?(Integer) && composite_type_id?(expected_tid)
          match_idx = candidates.each_with_index do |v, ci|
            next if used.include?(ci)
            next unless param_candidate?(v, machine, frame_size)

            break ci if pointer_to_type_id?(v[:type_id], expected_tid, canon)
          end
        end
        if match_idx.is_a?(Integer)
          used << match_idx
          params[i] = candidates[match_idx]
        end
      end

      unmatched_reg_param = candidates.each_with_index.any? do |v, ci|
        !used.include?(ci) && v[:storage] == "register" && param_candidate?(v, machine, frame_size)
      end
      has_live_reg_param = params.any? { |v| v && v[:storage] == "register" } || !this_register.nil?
      if ppc && !varargs && has_live_reg_param && !unmatched_reg_param
        arg_types.each_with_index do |expected_tid, i|
          params[i] ||= { type_id: expected_tid, dead: true }
        end
      end

      locals = candidates.each_with_index.filter_map { |v, ci| v unless used.include?(ci) }
      params = params.compact.empty? ? [] : params
      [params, locals, this_eliminated, this_register]
    end

    def composite_type_id?(tid)
      return false unless tid && tid >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      rec = @pdb.tpi_stream[tid]
      rec && COMPOSITE_KINDS.include?(rec.kind)
    end

    def pointer_to_type_id?(tid, target_tid, canon)
      return false unless tid && tid >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      rec = @pdb.tpi_stream[tid]
      rec && rec.kind == :pointer && rec.payload && canon.call(rec.payload.pointee_type) == target_tid
    end

    def param_candidate?(var, machine, frame_size = nil)
      if var[:storage] == "register"
        reg = var[:register]
        return true if reg.nil?
        if machine.start_with?("powerpc")
          return /\Ar(?:[3-9]|10)\z/.match?(reg) ||
                 /\Af(?:[1-9]|1[0-3])\z/.match?(reg) ||
                 /\Av(?:[1-9]|1[0-3])\z/.match?(reg)
        end
        return true
      end
      if machine.start_with?("powerpc") && frame_size && var[:register] == "r1"
        return var[:offset] && var[:offset] >= frame_size + 16
      end
      # On stack, positive offsets are usually incoming/home parameter slots
      var[:offset].nil? || var[:offset] >= 0
    end

    def map_register(machine, reg_id)
      if machine.start_with?("powerpc")
        PPC_REGISTERS[reg_id] || "reg_#{reg_id}"
      elsif machine == "amd64"
        X64_REGISTERS[reg_id] || "reg_#{reg_id}"
      elsif machine == "x86"
        X86_REGISTERS[reg_id] || "reg_#{reg_id}"
      else
        "reg_#{reg_id}"
      end
    end

    def collect_lines
      names = @pdb.names
      has_omap = @pdb.omap_from_src && !@pdb.omap_from_src.empty?

      source_files = []
      file_id_by_key = {}
      line_entries = []

      @pdb.load_all_modules!.each_value do |mod|
        next unless mod

        checksums = mod.file_checksums
        mod.line_fragments.each do |frag|
          frag_seg = frag.header.reloc_segment
          frag_off = frag.header.reloc_offset
          frag_len = frag.header.code_size
          frag_rva = @resolver.segment_offset_to_rva(frag_seg, frag_off, omap: false)
          next unless frag_rva

          frag.blocks.each do |blk|
            chk = checksums&.at_offset(blk.header.file_checksum_offset)
            raw_path = chk && names ? names.string_at(chk.file_name_offset) : nil
            next if raw_path.nil? || raw_path.empty?

            chk_type = chk.hash_type.to_s
            chk_hex = chk_type == "none" ? nil : chk.checksum_hex
            fkey = [raw_path, chk_type, chk_hex]
            fid = file_id_by_key[fkey]
            unless fid
              fid = source_files.size
              file_id_by_key[fkey] = fid
              source_files << {
                id:            fid,
                path:          raw_path,
                checksum_type: chk_type,
                checksum_hex:  chk_hex
              }
            end

            lines = blk.lines
            lines.each_with_index do |ln, idx|
              rva = if has_omap
                      @resolver.segment_offset_to_rva(frag_seg, frag_off + ln.offset, omap: true)
                    else
                      frag_rva + ln.offset
                    end
              next unless rva && rva.positive?

              next_off = idx + 1 < lines.size ? lines[idx + 1].offset : frag_len
              len = next_off - ln.offset
              len = 4 if len <= 0
              len = 0x1000 if len > 0x1000
              line_entries << [rva, len, fid, ln.start_line]
            end
          end
        end
      end

      [source_files, line_entries]
    end
  end
end
