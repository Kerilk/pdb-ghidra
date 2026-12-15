# frozen_string_literal: true

require "json"
require "set"
require "tempfile"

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
      1 => "al", 2 => "cl", 3 => "dl", 4 => "bl",
      5 => "ah", 6 => "ch", 7 => "dh", 8 => "bh",
      9 => "ax", 10 => "cx", 11 => "dx", 12 => "bx",
      13 => "sp", 14 => "bp", 15 => "si", 16 => "di",
      17 => "eax", 18 => "ecx", 19 => "edx", 20 => "ebx",
      21 => "esp", 22 => "ebp", 23 => "esi", 24 => "edi",
      154 => "xmm0", 155 => "xmm1", 156 => "xmm2", 157 => "xmm3",
      158 => "xmm4", 159 => "xmm5", 160 => "xmm6", 161 => "xmm7",
      194 => "xmm0l", 195 => "xmm1l", 196 => "xmm2l", 197 => "xmm3l",
      198 => "xmm4l", 199 => "xmm5l", 200 => "xmm6l", 201 => "xmm7l",
      202 => "xmm0h", 203 => "xmm1h", 204 => "xmm2h", 205 => "xmm3h",
      206 => "xmm4h", 207 => "xmm5h", 208 => "xmm6h", 209 => "xmm7h",
      252 => "xmm8", 253 => "xmm9", 254 => "xmm10", 255 => "xmm11",
      256 => "xmm12", 257 => "xmm13", 258 => "xmm14", 259 => "xmm15",
      292 => "xmm8l", 293 => "xmm9l", 294 => "xmm10l", 295 => "xmm11l",
      296 => "xmm12l", 297 => "xmm13l", 298 => "xmm14l", 299 => "xmm15l",
      300 => "xmm8h", 301 => "xmm9h", 302 => "xmm10h", 303 => "xmm11h",
      304 => "xmm12h", 305 => "xmm13h", 306 => "xmm14h", 307 => "xmm15h",
      324 => "sil", 325 => "dil", 326 => "bpl", 327 => "spl",
      328 => "rax", 329 => "rbx", 330 => "rcx", 331 => "rdx",
      332 => "rsi", 333 => "rdi", 334 => "rbp", 335 => "rsp",
      336 => "r8",  337 => "r9",  338 => "r10", 339 => "r11",
      340 => "r12", 341 => "r13", 342 => "r14", 343 => "r15",
      344 => "r8b", 345 => "r9b", 346 => "r10b", 347 => "r11b",
      348 => "r12b", 349 => "r13b", 350 => "r14b", 351 => "r15b",
      352 => "r8w", 353 => "r9w", 354 => "r10w", 355 => "r11w",
      356 => "r12w", 357 => "r13w", 358 => "r14w", 359 => "r15w",
      360 => "r8d", 361 => "r9d", 362 => "r10d", 363 => "r11d",
      364 => "r12d", 365 => "r13d", 366 => "r14d", 367 => "r15d"
    }.freeze

    attr_reader :pdb, :resolver

    def initialize(pdb, repair_fieldlists: true, include_lines: true, include_inlines: true, include_reg_locals: false)
      @pdb = pdb
      @resolver = pdb.resolver
      @repair_fieldlists = repair_fieldlists
      @include_lines = include_lines
      @include_inlines = include_inlines
      @include_reg_locals = include_reg_locals
    end

    def export
      build_ir.first
    end

    def export_to_file(path)
      _, stats = run_export(stream_to_path: path)
      stats
    end

    def build_ir
      run_export(stream_to_path: nil)
    end

    def run_export(stream_to_path: nil)
      ipi_stream = @pdb.respond_to?(:ipi_stream) ? @pdb.ipi_stream : nil
      has_ipi = ipi_stream && !ipi_stream.records.empty?
      @resolver.repair_split_fieldlists! if @repair_fieldlists && !has_ipi

      machine = @pdb.dbi_stream&.header&.machine&.to_s || "unknown"
      endian = big_endian_machine?(machine) ? "big" : "little"
      pointer_size = infer_pointer_size(machine)
      fast_rva_ctx = build_fast_rva_context

      canonical_map, ordered_tpi_records, opaque_ids = build_canonical_type_index
      ipi_type_sources = collect_ipi_type_sources(canonical_map)
      has_ipi_type_sources = !ipi_type_sources.empty?

      streaming_types = !stream_to_path.nil? && has_ipi_type_sources
      types_frag = streaming_types ? Tempfile.new(["pdb_types_", ".jsonfrag"], binmode: true) : nil
      lines_frag = stream_to_path ? Tempfile.new(["pdb_lines_", ".jsonfrag"], binmode: true) : nil
      inlines_frag = stream_to_path ? Tempfile.new(["pdb_inlines_", ".jsonfrag"], binmode: true) : nil

      begin
        exported_types = []
        trailing_prim_types = []
        seen_type_ids = Set.new
        vftable_count = 0
        type_count = 0
        type_source_count = 0
        vft_meta_by_id = {}

        write_type_entry = lambda do |entry|
          if streaming_types
            types_frag.write(",") if type_count.positive?
            types_frag.write(JSON.generate(entry))
          else
            exported_types << entry
          end
          type_count += 1
        end

        collecting_trailing = false
        ensure_primitive = lambda do |ti|
          return unless ti && ti < PDB::TpiStream::TYPE_INDEX_BEGIN_MIN
          return if seen_type_ids.include?(ti)

          seen_type_ids << ti
          st = PDB::CodeView::SimpleType.new(ti)
          prim_entry = {
            id:        ti,
            kind:      "primitive",
            primitive: st.kind.to_s,
            pointer:   st.mode != :direct,
            size:      primitive_size(st, pointer_size)
          }
          if streaming_types && collecting_trailing
            trailing_prim_types << prim_entry
          else
            write_type_entry.call(prim_entry)
          end
        end

        # Emit all referenced/useful TPI records in ascending ID order.
        canon = ->(ti) { canonical_id(ti, canonical_map, ensure_primitive) }

        ordered_tpi_records.each do |rec|
          cid = rec.type_index
          next if seen_type_ids.include?(cid)

          entry = build_type_entry(rec, cid, opaque_ids.include?(cid), canon, pointer_size)
          next unless entry

          seen_type_ids << cid
          has_vft_slots = entry[:vftable_slots] && !entry[:vftable_slots].empty?
          vftable_count += 1 if has_vft_slots

          if %w[struct class interface].include?(entry[:kind])
            zero_bases = (entry[:bases] || []).filter_map { |b| b[:type_id] if !b[:virtual] && b[:offset].zero? }
            vft_meta_by_id[cid] = [entry[:name], has_vft_slots, entry[:vftable_parent_id], zero_bases]
          end

          if has_ipi_type_sources && %w[enum struct class interface union].include?(entry[:kind])
            if (src = ipi_type_sources[cid])
              entry[:source_file] = src[:file]
              entry[:source_line] = src[:line] if src[:origin] == "ipi" && src[:line]&.positive?
              entry[:source_origin] = src[:origin]
              type_source_count += 1
            end
          end

          write_type_entry.call(entry)
        end

        if streaming_types
          collecting_trailing = true
          ordered_tpi_records = nil
          ipi_type_sources = nil
          GC.start
        end

        mod_res = collect_modules(
          machine, canon, canonical_map, fast_rva_ctx,
          collect_type_sources: !has_ipi_type_sources,
          lines_io:             lines_frag,
          inlines_io:           inlines_frag
        )
        functions        = mod_res[:functions]
        thunks           = mod_res[:thunks]
        mod_globals      = mod_res[:mod_globals]
        mod_udts         = mod_res[:mod_udts]
        mod_constants    = mod_res[:mod_constants]
        top_labels       = mod_res[:top_labels]
        c13_type_sources = mod_res[:c13_sources]
        call_sites       = mod_res[:call_sites]
        heap_alloc_sites = mod_res[:heap_alloc_sites]
        inlinees         = mod_res[:inlinees]
        inline_sites     = mod_res[:inline_sites]
        inline_count     = mod_res[:inline_count]
        source_files     = mod_res[:source_files]
        line_entries     = mod_res[:line_entries]
        line_count       = mod_res[:line_count]

        typedefs = collect_typedefs(canon, seen_type_ids, mod_udts)
        unless has_ipi_type_sources
          type_source_count = attach_type_sources(exported_types, c13_type_sources)
        end
        vftable_class_map = build_vftable_class_map_from_meta(vft_meta_by_id)
        globals = collect_globals(mod_globals, canon, fast_rva_ctx, vftable_class_map)
        constants = collect_constants(mod_constants, canon)

        covered_rvas = Set.new
        functions.each { |f| covered_rvas << f[:rva] }
        thunks.each { |t| covered_rvas << t[:rva] }
        globals.each { |g| covered_rvas << g[:rva] if g[:rva]&.positive? }

        publics = collect_publics(covered_rvas, vftable_class_map, fast_rva_ctx)

        unless trailing_prim_types.empty?
          trailing_prim_types.each { |pe| write_type_entry.call(pe) }
          type_count += trailing_prim_types.size if streaming_types
        end

        info_hdr = @pdb.info_stream&.header
        metadata = {
          machine:              machine,
          endian:               endian,
          pointer_size:         pointer_size,
          guid:                 info_hdr&.guid&.to_s,
          age:                  info_hdr&.age,
          has_ipi_type_sources: has_ipi_type_sources
        }

        stats = {
          types:            type_count,
          type_sources:     type_source_count,
          vftables:         vftable_count,
          typedefs:         typedefs.size,
          constants:        constants.size,
          functions:        functions.size,
          thunks:           thunks.size,
          globals:          globals.size,
          publics:          publics.size,
          labels:           top_labels.size,
          call_sites:       call_sites.size,
          heap_alloc_sites: heap_alloc_sites.size,
          inlinees:         inlinees.size,
          inline_sites:     inline_count,
          source_files:     source_files.size,
          line_entries:     line_count
        }

        if stream_to_path
          types_frag&.flush
          lines_frag.flush
          inlines_frag.flush
          assemble_streamed_json(
            stream_to_path,
            metadata:         metadata,
            types_frag:       types_frag,
            exported_types:   exported_types,
            typedefs:         typedefs,
            constants:        constants,
            source_files:     source_files,
            inlinees:         inlinees,
            functions:        functions,
            thunks:           thunks,
            globals:          globals,
            publics:          publics,
            labels:           top_labels,
            call_sites:       call_sites,
            heap_alloc_sites: heap_alloc_sites,
            inlines_frag:     inlines_frag,
            lines_frag:       lines_frag
          )
          return [nil, stats]
        end

        ir = {
          schema_version:   PdbGhidra::IR_SCHEMA_VERSION,
          metadata:         metadata,
          types:            exported_types,
          typedefs:         typedefs,
          constants:        constants,
          source_files:     source_files,
          inlinees:         inlinees,
          functions:        functions,
          thunks:           thunks,
          globals:          globals,
          publics:          publics,
          labels:           top_labels,
          call_sites:       call_sites,
          heap_alloc_sites: heap_alloc_sites,
          inline_sites:     inline_sites,
          line_entries:     line_entries
        }
        [ir, stats]
      ensure
        [types_frag, lines_frag, inlines_frag].each do |tf|
          next unless tf

          tf.close! rescue nil
        end
      end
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

    def write_json_array_elements(io, arr)
      io.write("[")
      arr.each_with_index do |item, idx|
        io.write(",") if idx.positive?
        io.write(JSON.generate(item))
      end
      io.write("]")
    end

    def assemble_streamed_json(
      path, metadata:, types_frag:, exported_types:, typedefs:, constants:,
      source_files:, inlinees:, functions:, thunks:, globals:, publics:, labels:,
      call_sites:, heap_alloc_sites:, inlines_frag:, lines_frag:
    )
      File.open(path, "wb") do |io|
        io.write("{\"schema_version\":")
        io.write(PdbGhidra::IR_SCHEMA_VERSION.to_s)
        io.write(",\"metadata\":")
        io.write(JSON.generate(metadata))

        io.write(",\"types\":")
        if types_frag
          io.write("[")
          types_frag.rewind
          IO.copy_stream(types_frag, io)
          io.write("]")
        else
          write_json_array_elements(io, exported_types)
        end

        {
          "typedefs"         => typedefs,
          "constants"        => constants,
          "source_files"     => source_files,
          "inlinees"         => inlinees,
          "functions"        => functions,
          "thunks"           => thunks,
          "globals"          => globals,
          "publics"          => publics,
          "labels"           => labels,
          "call_sites"       => call_sites,
          "heap_alloc_sites" => heap_alloc_sites
        }.each do |k, arr|
          io.write(",\"")
          io.write(k)
          io.write("\":")
          write_json_array_elements(io, arr)
        end

        io.write(",\"inline_sites\":[")
        inlines_frag.rewind
        IO.copy_stream(inlines_frag, io)
        io.write("]")

        io.write(",\"line_entries\":[")
        lines_frag.rewind
        IO.copy_stream(lines_frag, io)
        io.write("]}")
      end
    end

    def build_fast_rva_context
      orig = @pdb.respond_to?(:section_headers_orig) ? @pdb.section_headers_orig : nil
      secs = (orig && !orig.empty?) ? orig : (@pdb.respond_to?(:section_headers) ? @pdb.section_headers : nil)
      sec_vas = [nil]
      secs&.each { |s| sec_vas << s.virtual_address }

      omap_rvas = []
      omap_tos = []
      if @pdb.respond_to?(:omap_from_src) && (omap = @pdb.omap_from_src) && !omap.empty?
        omap.entries.each do |e|
          omap_rvas << e.rva
          omap_tos << e.rva_to
        end
      end

      {
        sec_vas:   sec_vas.length > 1 ? sec_vas : nil,
        omap_rvas: omap_rvas,
        omap_tos:  omap_tos,
        has_omap:  !omap_rvas.empty?
      }
    end

    def fast_rva(seg, off, ctx)
      return nil if seg.nil? || seg <= 0

      sec_vas = ctx[:sec_vas]
      unless sec_vas
        return @resolver.segment_offset_to_rva(seg, off)
      end

      base = sec_vas[seg]
      return nil unless base

      raw_rva = base + off
      omap_rvas = ctx[:omap_rvas]
      return raw_rva if omap_rvas.empty?

      pos = omap_rvas.bsearch_index { |r| r > raw_rva }
      idx = pos ? pos - 1 : omap_rvas.length - 1
      return nil if idx < 0

      to = ctx[:omap_tos][idx]
      return nil if to.zero?

      to + (raw_rva - omap_rvas[idx])
    end

    def fast_raw_rva(seg, off, ctx)
      return nil if seg.nil? || seg <= 0

      sec_vas = ctx[:sec_vas]
      return @resolver.segment_offset_to_rva(seg, off, omap: false) unless sec_vas

      base = sec_vas[seg]
      base ? (base + off) : nil
    end

    def fast_translate_raw_rva(raw_rva, ctx)
      omap_rvas = ctx[:omap_rvas]
      return raw_rva if omap_rvas.empty?

      pos = omap_rvas.bsearch_index { |r| r > raw_rva }
      idx = pos ? pos - 1 : omap_rvas.length - 1
      return nil if idx < 0

      to = ctx[:omap_tos][idx]
      return nil if to.zero?

      to + (raw_rva - omap_rvas[idx])
    end

    def fast_frag_omap_delta(frag_raw_rva, frag_len, ctx)
      omap_rvas = ctx[:omap_rvas]
      return [:const, 0] if omap_rvas.empty?

      pos = omap_rvas.bsearch_index { |r| r > frag_raw_rva }
      idx = pos ? pos - 1 : omap_rvas.length - 1
      return [:unmapped, 0] if idx < 0

      next_rva = idx + 1 < omap_rvas.length ? omap_rvas[idx + 1] : 0x7FFF_FFFF
      if frag_raw_rva + frag_len <= next_rva
        to = ctx[:omap_tos][idx]
        return to.zero? ? [:unmapped, 0] : [:const, to - omap_rvas[idx]]
      end

      [:per_line, 0]
    end

    def each_module_stream
      dbi = @pdb.dbi_stream
      if dbi.respond_to?(:modules) && @pdb.respond_to?(:stream_bytes)
        dbi.modules.each_with_index do |mod_info, idx|
          next unless mod_info

          si = mod_info.stream_index
          next if si.nil? || si == 0xFFFF

          raw = @pdb.stream_bytes(si)
          next unless raw && !raw.empty?

          yield idx, mod_info, PDB::ModuleStream.load(raw, mod_info)
        end
      elsif @pdb.respond_to?(:load_all_modules!)
        @pdb.load_all_modules!.each do |idx, mod|
          yield idx, nil, mod if mod
        end
      end
    end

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
        if sym.is_a?(Hash)
          name = sym[:name].to_s
          raw_ti = sym[:type_index]
        else
          p = sym.payload
          return unless p

          name = p.name.to_s
          raw_ti = p.type_index
        end
        return if name.empty?

        tid = canon.call(raw_ti)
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

    def collect_globals(mod_globals, canon, fast_rva_ctx = nil, vftable_class_map = nil)
      by_key = {}
      ingest = lambda do |sym, scope|
        if sym.is_a?(Hash)
          p_name = sym[:name]
          p_ti   = sym[:type_index]
          p_off  = sym[:offset]
          p_seg  = sym[:segment]
        else
          p = sym.payload
          return unless p

          p_name = p.name.to_s
          p_ti   = p.type_index
          p_off  = p.offset
          p_seg  = p.segment
        end
        return if p_name.empty?

        if scope == "tls_global" || scope == "tls_local"
          key = [scope, p_off, p_name]
          return if by_key.key?(key)

          ns, short = self.class.split_cpp_name(p_name)
          by_key[key] = {
            rva:        0,
            tls_offset: p_off,
            segment:    p_seg,
            name:       p_name,
            short_name: short,
            namespace:  ns,
            scope:      scope,
            type_id:    canon.call(p_ti)
          }
        else
          rva = fast_rva_ctx ? fast_rva(p_seg, p_off, fast_rva_ctx) : @resolver.segment_offset_to_rva(p_seg, p_off)
          return unless rva && rva.positive?

          key = [rva, p_name]
          return if by_key.key?(key)

          ns, short = self.class.split_cpp_name(p_name)
          entry = {
            rva:        rva,
            name:       p_name,
            short_name: short,
            namespace:  ns,
            scope:      scope,
            type_id:    canon.call(p_ti)
          }
          if vftable_class_map
            cls_name = vftable_class_name_for_symbol(p_name)
            vft_cid = cls_name ? vftable_class_map[cls_name] : nil
            entry[:vftable_class_id] = vft_cid if vft_cid
          end
          by_key[key] = entry
        end
      end

      if (sym_stream = @pdb.symbol_records)
        sym_stream.records.each do |sym|
          case sym.kind
          when :s_gdata32   then ingest.call(sym, "global")
          when :s_ldata32   then ingest.call(sym, "local")
          when :s_gthread32 then ingest.call(sym, "tls_global")
          when :s_lthread32 then ingest.call(sym, "tls_local")
          end
        end
      end

      mod_globals.each do |sym|
        if sym.is_a?(Hash)
          ingest.call(sym, sym[:scope])
        else
          scope = case sym.kind
                  when :s_gdata32   then "global"
                  when :s_ldata32   then "local"
                  when :s_gthread32 then "tls_global"
                  when :s_lthread32 then "tls_local"
                  end
          ingest.call(sym, scope) if scope
        end
      end

      by_key.values.sort_by { |g| [g[:rva], g[:tls_offset] || 0, g[:name]] }
    end

    def vftable_class_name_for_symbol(name)
      if name.end_with?("::`vftable'")
        name.byteslice(0, name.bytesize - 11)
      elsif name =~ /\A\?\?_7([^@]+(?:@[^@]+)*)@@6B@\z/
        Regexp.last_match(1).split("@").reverse.join("::")
      end
    end

    def build_vftable_class_map_from_meta(meta_by_id)
      effective_vft = {}
      meta_by_id.each_key do |tid|
        resolve_effective_vft_meta(tid, meta_by_id, effective_vft, Set.new)
      end

      map = {}
      meta_by_id.each do |tid, meta|
        name = meta[0]
        vft_id = effective_vft[tid]
        next unless vft_id && name && !name.empty?

        map[name] ||= vft_id
      end
      map
    end

    def resolve_effective_vft_meta(tid, meta_by_id, effective_vft, visiting)
      return effective_vft[tid] if effective_vft.key?(tid)
      return nil if tid.nil? || visiting.include?(tid)

      meta = meta_by_id[tid]
      return nil unless meta

      if meta[1]
        effective_vft[tid] = tid
        return tid
      end

      visiting.add(tid)
      begin
        if meta[2]
          res = resolve_effective_vft_meta(meta[2], meta_by_id, effective_vft, visiting)
          return effective_vft[tid] = res if res
        end
        meta[3].each do |btid|
          res = resolve_effective_vft_meta(btid, meta_by_id, effective_vft, visiting)
          return effective_vft[tid] = res if res
        end
      ensure
        visiting.delete(tid)
      end
      nil
    end

    def collect_publics(covered_rvas, vftable_class_map, fast_rva_ctx = nil)
      sym_stream = @pdb.symbol_records
      return [] unless sym_stream

      seen_rvas = Set.new
      result = []
      sym_stream.publics.each do |sym|
        p = sym.payload
        next unless p

        rva = fast_rva_ctx ? fast_rva(p.segment, p.offset, fast_rva_ctx) : @resolver.segment_offset_to_rva(p.segment, p.offset)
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
        cls_name = vftable_class_name_for_symbol(name)
        vft_cid = cls_name ? vftable_class_map[cls_name] : nil
        entry[:vftable_class_id] = vft_cid if vft_cid
        result << entry
      end
      result.sort_by { |pub| pub[:rva] }
    end

    RAW_S_END            = 0x0006
    RAW_S_FRAMEPROC      = 0x1012
    RAW_S_THUNK32        = 0x1102
    RAW_S_BLOCK32        = 0x1103
    RAW_S_WITH32         = 0x1104
    RAW_S_LABEL32        = 0x1105
    RAW_S_REGISTER       = 0x1106
    RAW_S_CONSTANT       = 0x1107
    RAW_S_UDT            = 0x1108
    RAW_S_BPREL32        = 0x110b
    RAW_S_LDATA32        = 0x110c
    RAW_S_GDATA32        = 0x110d
    RAW_S_LPROC32        = 0x110f
    RAW_S_GPROC32        = 0x1110
    RAW_S_REGREL32       = 0x1111
    RAW_S_LTHREAD32      = 0x1112
    RAW_S_GTHREAD32      = 0x1113
    RAW_S_MANSLOT        = 0x1120
    RAW_S_SEPCODE        = 0x1132
    RAW_S_CALLSITEINFO   = 0x1139
    RAW_S_LOCAL          = 0x113e
    RAW_S_DEFRANGE       = 0x113f
    RAW_S_DEFRANGE_SUB   = 0x1140
    RAW_S_DEFRANGE_REG   = 0x1141
    RAW_S_DEFRANGE_FP    = 0x1142
    RAW_S_DEFRANGE_SUBR  = 0x1143
    RAW_S_DEFRANGE_FPFS  = 0x1144
    RAW_S_DEFRANGE_REGR  = 0x1145
    RAW_S_LPROC32_ID     = 0x1146
    RAW_S_GPROC32_ID     = 0x1147
    RAW_S_INLINESITE     = 0x114d
    RAW_S_INLINESITE_END = 0x114e
    RAW_S_FILESTATIC     = 0x1153
    RAW_S_INLINESITE2    = 0x115d
    RAW_S_HEAPALLOCSITE  = 0x115e

    RAW_DEFRANGE_KINDS = {
      RAW_S_DEFRANGE      => true,
      RAW_S_DEFRANGE_SUB  => true,
      RAW_S_DEFRANGE_REG  => true,
      RAW_S_DEFRANGE_FP   => true,
      RAW_S_DEFRANGE_SUBR => true,
      RAW_S_DEFRANGE_FPFS => true,
      RAW_S_DEFRANGE_REGR => true
    }.freeze

    DEFRANGE_KINDS = %i[
      s_defrange_register
      s_defrange_framepointer_rel_full_scope
      s_defrange_framepointer_rel
      s_defrange_register_rel
      s_defrange_subfield_register
      s_defrange_register_rel_full_scope
    ].freeze

    def collect_modules(machine, canon, canonical_map, fast_rva_ctx, collect_type_sources: false, lines_io: nil, inlines_io: nil)
      state = {
        functions:            {},
        thunks:               {},
        mod_globals:          [],
        mod_udts:             [],
        mod_constants:        [],
        top_labels_raw:       [],
        call_sites_map:       {},
        heap_alloc_sites_map: {},
        inlinee_names:        [],
        inlinee_idx_by_name:  {},
        inlinee_name_cache:   {},
        inline_sites_map:     inlines_io ? nil : {},
        seen_inline_keys:     inlines_io ? Set.new : nil,
        inline_count:         0,
        inlines_io:           inlines_io,
        source_files:         [],
        file_id_by_key:       {},
        line_entries:         lines_io ? nil : [],
        seen_line_pages:      {},
        line_count:           0,
        lines_io:             lines_io,
        class_file_counts:    collect_type_sources ? Hash.new { |h, k| h[k] = Hash.new(0) } : nil,
        names:                @pdb.respond_to?(:names) ? @pdb.names : nil,
        ipi:                  @include_inlines && @pdb.respond_to?(:ipi_stream) ? @pdb.ipi_stream : nil,
        canonical_map:        canonical_map,
        fast_rva_ctx:         fast_rva_ctx,
        collect_type_sources: collect_type_sources
      }

      dbi = @pdb.dbi_stream
      if dbi.respond_to?(:modules) && @pdb.respond_to?(:stream_bytes)
        dbi.modules.each do |mod_info|
          next unless mod_info

          si = mod_info.stream_index
          next if si.nil? || si == 0xFFFF

          raw = @pdb.stream_bytes(si)
          next unless raw && !raw.empty?

          scan_raw_module(raw, mod_info, machine, canon, state)
        end
      elsif @pdb.respond_to?(:load_all_modules!)
        @pdb.load_all_modules!.each_value do |mod|
          scan_object_module(mod, machine, canon, state) if mod
        end
      end

      functions = state[:functions]
      thunks = state[:thunks]
      thunks.reject! { |rva, _| functions.key?(rva) }

      seen_top = Set.new
      top_labels = []
      state[:top_labels_raw].each do |l|
        key = [l[:rva], l[:name]]
        next if seen_top.include?(key)

        seen_top << key
        top_labels << l
      end
      top_labels.sort_by! { |l| [l[:rva], l[:name]] }

      c13_sources = collect_type_sources ? finalize_c13_type_sources(state[:class_file_counts]) : {}
      call_sites = state[:call_sites_map].keys.sort.map { |rva| [rva, state[:call_sites_map][rva]] }
      heap_alloc_sites = state[:heap_alloc_sites_map].keys.sort.map { |rva| state[:heap_alloc_sites_map][rva] }
      inline_sites = state[:inline_sites_map] ? state[:inline_sites_map].keys.sort.map { |k| state[:inline_sites_map][k] } : []

      {
        functions:        functions.values.sort_by { |f| f[:rva] },
        thunks:           thunks.values.sort_by { |t| t[:rva] },
        mod_globals:      state[:mod_globals],
        mod_udts:         state[:mod_udts],
        mod_constants:    state[:mod_constants],
        top_labels:       top_labels,
        c13_sources:      c13_sources,
        call_sites:       call_sites,
        heap_alloc_sites: heap_alloc_sites,
        inlinees:         state[:inlinee_names],
        inline_sites:     inline_sites,
        inline_count:     state[:inline_count],
        source_files:     state[:source_files],
        line_entries:     state[:line_entries] || [],
        line_count:       state[:line_count]
      }
    end

    def raw_zstring(buf, offset, rec_end)
      return "" if offset >= rec_end

      nul = buf.index("\0".b, offset)
      len = (nul && nul < rec_end) ? (nul - offset) : (rec_end - offset)
      len.positive? ? buf.byteslice(offset, len) : ""
    end

    def scan_raw_c13(raw, mod_info, state)
      c13_len = mod_info.c13_lines_byte_size
      return [nil, {}, nil] if c13_len <= 0

      c13_start = mod_info.symbol_byte_size + mod_info.c11_lines_byte_size
      c13_end = [c13_start + c13_len, raw.bytesize].min
      return [nil, {}, nil] if c13_start >= c13_end

      checksum_entries = nil
      inlinee_map = {}
      line_subsections = []
      collect_lines_now = @include_lines || state[:collect_type_sources]

      pos = c13_start
      while pos + 8 <= c13_end
        rem = (pos - c13_start) & 3
        unless rem.zero?
          pos += 4 - rem
          break if pos + 8 > c13_end
        end

        kind, len = raw.unpack("VV", offset: pos)
        d = pos + 8
        break if d + len > c13_end

        case kind
        when 0x00F4 # file_checksums
          checksum_entries = parse_raw_file_checksums(raw, d, d + len)
        when 0x00F6 # inlinee_lines
          parse_raw_inlinee_lines(raw, d, d + len, inlinee_map) if @include_inlines
        when 0x00F2 # lines
          line_subsections << [d, d + len] if collect_lines_now
        end

        pos = d + len
      end

      frag_files = state[:collect_type_sources] ? {} : nil
      if !line_subsections.empty? && checksum_entries
        ctx = state[:fast_rva_ctx]
        names = state[:names]
        source_files = state[:source_files]
        file_id_by_key = state[:file_id_by_key]
        seen_line_pages = state[:seen_line_pages]
        has_omap = ctx[:has_omap]

        line_subsections.each do |d, d_end|
          next if d + 12 > d_end

          reloc_off, reloc_seg, flags, frag_len = raw.unpack("VvvV", offset: d)
          has_cols = (flags & 1) != 0

          if frag_files
            key = (reloc_seg << 32) | reloc_off
            if !frag_files.key?(key) && d + 24 <= d_end
              first_fchk = raw.unpack1("V", offset: d + 12)
              chk = checksum_entries[first_fchk]
              if chk && names
                raw_path = names.string_at(chk[0])
                frag_files[key] = raw_path if raw_path && !raw_path.empty?
              end
            end
          end

          next unless @include_lines

          frag_raw_rva = fast_raw_rva(reloc_seg, reloc_off, ctx)
          next unless frag_raw_rva

          omap_mode, omap_delta = has_omap ? fast_frag_omap_delta(frag_raw_rva, frag_len, ctx) : [:const, 0]
          next if omap_mode == :unmapped

          bpos = d + 12
          while bpos + 12 <= d_end
            fchk, nlines, bsize = raw.unpack("VVV", offset: bpos)
            break if bsize < 12 || bpos + bsize > d_end

            fid = register_raw_checksum_file(checksum_entries[fchk], names, source_files, file_id_by_key)
            if fid && nlines.positive?
              row_base = bpos + 12
              max_rows = (bsize - 12) / (has_cols ? 12 : 8)
              cnt = [nlines, max_rows].min
              i = 0
              while i < cnt
                lpos = row_base + i * 8
                ln_off, flags_u32 = raw.unpack("VV", offset: lpos)
                start_line = flags_u32 & 0x00FF_FFFF
                raw_line_rva = frag_raw_rva + ln_off
                rva = omap_mode == :const ? (raw_line_rva + omap_delta) : fast_translate_raw_rva(raw_line_rva, ctx)
                if rva && rva.positive? && mark_seen_line_rva(rva, seen_line_pages)
                  next_off = (i + 1 < cnt) ? raw.unpack1("V", offset: lpos + 8) : frag_len
                  len = next_off - ln_off
                  len = 4 if len <= 0
                  len = 0x1000 if len > 0x1000
                  emit_line_entry(rva, len, fid, start_line, state)
                end
                i += 1
              end
            end

            bpos += bsize
          end
        end
      end

      [checksum_entries, inlinee_map, frag_files]
    end

    def parse_raw_file_checksums(raw, start_pos, end_pos)
      map = {}
      pos = start_pos
      while pos + 6 <= end_pos
        fname_off = raw.unpack1("V", offset: pos)
        chk_sz = raw.getbyte(pos + 4)
        hash_type = raw.getbyte(pos + 5)
        break if pos + 6 + chk_sz > end_pos

        chk_hex = (hash_type.zero? || chk_sz.zero?) ? nil : raw.byteslice(pos + 6, chk_sz).unpack1("H*")
        map[pos - start_pos] = [fname_off, hash_type, chk_hex]
        step = (6 + chk_sz + 3) & ~3
        pos += step
      end
      map
    end

    HASH_TYPE_NAMES = { 0 => "none", 1 => "md5", 2 => "sha1", 3 => "sha256" }.freeze

    def register_raw_checksum_file(chk_arr, names, source_files, file_id_by_key)
      return nil unless chk_arr && names

      raw_path = names.string_at(chk_arr[0])
      return nil if raw_path.nil? || raw_path.empty?

      chk_type = HASH_TYPE_NAMES[chk_arr[1]] || "none"
      chk_hex = chk_type == "none" ? nil : chk_arr[2]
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
      fid
    end

    def parse_raw_inlinee_lines(raw, start_pos, end_pos, inlinee_map)
      return if start_pos + 4 > end_pos

      sig = raw.unpack1("V", offset: start_pos)
      pos = start_pos + 4
      if sig.zero?
        while pos + 12 <= end_pos
          inl_id, file_id, line_num = raw.unpack("VVV", offset: pos)
          inlinee_map[inl_id] = [file_id, line_num]
          pos += 12
        end
      elsif sig == 1
        while pos + 16 <= end_pos
          inl_id, file_id, line_num, extra_cnt = raw.unpack("VVVV", offset: pos)
          inlinee_map[inl_id] = [file_id, line_num]
          pos += 16 + extra_cnt * 4
        end
      end
    end

    def decode_first_inline_site_entry(data, data_start, data_end, proc_off, init_file_id, init_line)
      pos = data_start
      code_offset_base = 0
      code_offset = 0
      cur_file = init_file_id
      cur_line = init_line

      while pos < data_end
        b0 = data.getbyte(pos)
        if b0 < 0x80
          op = b0
          pos += 1
        elsif (b0 & 0xC0) == 0x80
          break if pos + 2 > data_end
          op = data.unpack1("n", offset: pos) & 0x3FFF
          pos += 2
        elsif (b0 & 0xE0) == 0xC0
          break if pos + 4 > data_end
          op = data.unpack1("N", offset: pos) & 0x1FFF_FFFF
          pos += 4
        else
          break
        end
        break if op.zero?

        # Decode 1 compressed uint helper inline
        if pos >= data_end
          break
        end
        b1 = data.getbyte(pos)
        if b1 < 0x80
          u1 = b1
          pos += 1
        elsif (b1 & 0xC0) == 0x80
          break if pos + 2 > data_end
          u1 = data.unpack1("n", offset: pos) & 0x3FFF
          pos += 2
        elsif (b1 & 0xE0) == 0xC0
          break if pos + 4 > data_end
          u1 = data.unpack1("N", offset: pos) & 0x1FFF_FFFF
          pos += 4
        else
          break
        end

        case op
        when 1 # code_offset
          return [proc_off + code_offset_base + u1, cur_file, cur_line, 0]
        when 2 # change_code_offset_base
          code_offset_base = u1
        when 3 # change_code_offset
          return [proc_off + code_offset_base + code_offset + u1, cur_file, cur_line, 0]
        when 5 # change_file
          cur_file = u1
        when 6 # change_line_offset
          s1 = (u1 & 1) == 1 ? -(u1 >> 1) : (u1 >> 1)
          cur_line += s1
        when 11 # change_code_offset_and_line_offset
          code_offset += (u1 & 0x0F)
          sv = u1 >> 4
          cur_line += ((sv & 1) == 1 ? -(sv >> 1) : (sv >> 1))
          return [proc_off + code_offset_base + code_offset, cur_file, cur_line, 0]
        when 12 # change_code_length_and_code_offset
          break if pos >= data_end
          b2 = data.getbyte(pos)
          if b2 < 0x80
            u2 = b2; pos += 1
          elsif (b2 & 0xC0) == 0x80
            break if pos + 2 > data_end
            u2 = data.unpack1("n", offset: pos) & 0x3FFF; pos += 2
          elsif (b2 & 0xE0) == 0xC0
            break if pos + 4 > data_end
            u2 = data.unpack1("N", offset: pos) & 0x1FFF_FFFF; pos += 4
          else
            break
          end
          return [proc_off + code_offset_base + code_offset + u2, cur_file, cur_line, u1]
        end
      end
      nil
    end

    def scan_raw_module(raw, mod_info, machine, canon, state)
      checksum_entries, inlinee_map, frag_files = scan_raw_c13(raw, mod_info, state)

      sym_end = [mod_info.symbol_byte_size, raw.bytesize].min
      return if sym_end <= 4

      functions = state[:functions]
      thunks = state[:thunks]
      top_labels_raw = state[:top_labels_raw]
      call_sites_map = state[:call_sites_map]
      heap_alloc_sites_map = state[:heap_alloc_sites_map]
      ctx = state[:fast_rva_ctx]
      include_reg_locals = @include_reg_locals
      include_inlines = @include_inlines
      ipi = state[:ipi]
      names = state[:names]

      cur_proc = nil
      cur_local = nil
      proc_s_locals = []
      proc_vars = []
      proc_labels = []
      scope_stack = []
      inline_depth = 0
      non_proc_depth = 0

      pos = 4
      while pos + 4 <= sym_end
        rec_len = raw.unpack1("v", offset: pos)
        raw_kind = raw.unpack1("v", offset: pos + 2)
        rec_end = pos + 2 + rec_len
        break if rec_len < 2 || rec_end > sym_end

        p = pos + 4
        pos = rec_end

        cur_local = nil if cur_local && !RAW_DEFRANGE_KINDS[raw_kind]

        case raw_kind
        when RAW_S_DEFRANGE_REG
          if cur_local && (cur_local[:is_param] || include_reg_locals) && p + 12 <= rec_end
            reg, _attr, off_start, seg = raw.unpack("vvVv", offset: p)
            if cur_proc
              proc_seg = cur_proc[:segment]
              proc_off = cur_proc[:offset]
              proc_len = cur_proc[:code_size]
              rel = (seg == proc_seg) ? (off_start - proc_off) : nil
              if rel && rel >= 0 && (proc_len.zero? || rel < proc_len)
                prev_rel = cur_local[:best_reg_rel]
                if prev_rel.nil? || rel < prev_rel
                  cur_local[:best_reg] = reg
                  cur_local[:best_reg_rel] = rel
                end
              elsif cur_local[:is_param] && cur_local[:fallback_reg].nil?
                cur_local[:fallback_reg] = reg
              end
            end
          end
        when RAW_S_LOCAL
          if cur_proc && inline_depth.zero? && p + 6 < rec_end
            ti, fl = raw.unpack("Vv", offset: p)
            cur_local = {
              name:          raw_zstring(raw, p + 6, rec_end),
              type_index:    ti,
              is_param:      (fl & 0x1) != 0,
              is_opt_out:    (fl & 0x100) != 0,
              fp_offset:     nil,
              fp_rel_off:    nil,
              reg_rel_reg:   nil,
              reg_rel_off:   nil,
              reg_rel_first: nil,
              best_reg:      nil,
              best_reg_rel:  nil,
              fallback_reg:  nil
            }
            proc_s_locals << cur_local
          end
        when RAW_S_REGREL32
          if cur_proc && inline_depth.zero? && p + 10 < rec_end
            off, ti, reg = raw.unpack("l<Vv", offset: p)
            proc_vars << {
              name:     raw_zstring(raw, p + 10, rec_end),
              type_id:  canon.call(ti),
              storage:  "stack",
              register: map_register(machine, reg),
              offset:   off
            }
          end
        when RAW_S_INLINESITE, RAW_S_INLINESITE2
          if cur_proc
            scope_stack << :inline
            inline_depth += 1
            if include_inlines && p + 12 <= rec_end
              ann_start = raw_kind == RAW_S_INLINESITE2 ? p + 16 : p + 12
              if ann_start <= rec_end
                inl_id = raw.unpack1("V", offset: p + 8)
                iel = inlinee_map[inl_id]
                if (res = decode_first_inline_site_entry(raw, ann_start, rec_end, cur_proc[:offset], iel ? iel[0] : nil, iel ? iel[1] : 0))
                  rva = fast_rva(cur_proc[:segment], res[0], ctx)
                  if rva && rva.positive?
                    inl_name = resolve_inlinee_name(inl_id, ipi, state[:canonical_map], state[:inlinee_name_cache])
                    if inl_name && !inl_name.empty?
                      fid = checksum_entries ? (register_raw_checksum_file(checksum_entries[res[1]], names, state[:source_files], state[:file_id_by_key]) || -1) : -1
                      emit_inline_site_row(state, rva, res[3], inl_name, fid, res[2])
                    end
                  end
                end
              end
            end
          elsif non_proc_depth.positive?
            non_proc_depth += 1
          end
        when RAW_S_END, RAW_S_INLINESITE_END
          if cur_proc
            popped = scope_stack.pop
            inline_depth -= 1 if popped == :inline && inline_depth.positive?
            if scope_stack.empty?
              finalize_raw_proc(cur_proc, proc_s_locals, proc_vars, proc_labels, machine, canon, functions, ctx)
              if frag_files && (cls_ti = cur_proc_class_type_id(cur_proc[:type_index]))
                fname = frag_files[(cur_proc[:segment] << 32) | cur_proc[:offset]]
                if fname
                  cid = state[:canonical_map][cls_ti] || cls_ti
                  state[:class_file_counts][cid][fname] += 1
                end
              end
              cur_proc = nil
              cur_local = nil
              proc_s_locals = []
              proc_vars = []
              proc_labels = []
              inline_depth = 0
            end
          elsif non_proc_depth.positive?
            non_proc_depth -= 1
          end
        when RAW_S_GPROC32, RAW_S_LPROC32, RAW_S_GPROC32_ID, RAW_S_LPROC32_ID
          if cur_proc.nil?
            if p + 35 <= rec_end
              code_size = raw.unpack1("V", offset: p + 12)
              ti, off, seg, fl = raw.unpack("VVvC", offset: p + 24)
              cur_proc = {
                name:             raw_zstring(raw, p + 35, rec_end),
                type_index:       ti,
                offset:           off,
                segment:          seg,
                code_size:        code_size,
                no_return:        (fl & 0x08) != 0,
                scope:            (raw_kind == RAW_S_GPROC32 || raw_kind == RAW_S_GPROC32_ID) ? "global" : "local",
                frame_size:       nil,
                frame_flags:      nil,
                frame_local_base: nil,
                frame_param_base: nil
              }
              cur_local = nil
              proc_s_locals = []
              proc_vars = []
              proc_labels = []
              scope_stack = [:proc]
              inline_depth = 0
            end
          else
            scope_stack << :nested_proc
          end
        when RAW_S_DEFRANGE_FPFS
          if cur_local && cur_local[:fp_offset].nil? && p + 4 <= rec_end
            cur_local[:fp_offset] = raw.unpack1("l<", offset: p)
          end
        when RAW_S_FRAMEPROC
          if cur_proc && scope_stack.size == 1 && p + 26 <= rec_end
            cur_proc[:frame_size] = raw.unpack1("V", offset: p)
            fp_fl = raw.unpack1("V", offset: p + 22)
            cur_proc[:frame_flags] = extract_frame_flags_bits(fp_fl)
            cur_proc[:frame_local_base] = map_frame_base(machine, (fp_fl >> 14) & 3)
            cur_proc[:frame_param_base] = map_frame_base(machine, (fp_fl >> 16) & 3)
          end
        when RAW_S_CALLSITEINFO
          if p + 12 <= rec_end
            off, seg, ti = raw.unpack("VvxxV", offset: p)
            rva = fast_rva(seg, off, ctx)
            if rva && rva.positive?
              sig_cid = unwrap_call_signature_ti(ti, canon)
              call_sites_map[rva] ||= sig_cid if sig_cid
            end
          end
        when RAW_S_LABEL32
          if p + 7 < rec_end
            off, seg = raw.unpack("Vv", offset: p)
            lname = raw_zstring(raw, p + 7, rec_end)
            if !lname.empty? && !lname.start_with?("$")
              rva = fast_rva(seg, off, ctx)
              if rva && rva.positive?
                target = cur_proc ? proc_labels : top_labels_raw
                target << { rva: rva, name: lname }
              end
            end
          end
        when RAW_S_DEFRANGE_REGR
          if cur_local && cur_local[:reg_rel_off].nil? && p + 16 <= rec_end
            base_reg, fl, off, off_start, seg = raw.unpack("vvl<Vv", offset: p)
            if (fl & 1).zero?
              cur_local[:reg_rel_reg] = base_reg
              cur_local[:reg_rel_off] = off
              if cur_proc && seg == cur_proc[:segment]
                rel = off_start - cur_proc[:offset]
                cur_local[:reg_rel_first] = rel if rel >= 0 && (cur_proc[:code_size].zero? || rel < cur_proc[:code_size])
              end
            end
          end
        when RAW_S_DEFRANGE_FP
          if cur_local && cur_local[:fp_offset].nil? && p + 12 <= rec_end
            off, off_start, seg = raw.unpack("l<Vv", offset: p)
            cur_local[:fp_offset] = off
            if cur_proc && seg == cur_proc[:segment]
              rel = off_start - cur_proc[:offset]
              cur_local[:fp_rel_off] = rel if rel >= 0 && (cur_proc[:code_size].zero? || rel < cur_proc[:code_size])
            end
          end
        when RAW_S_HEAPALLOCSITE
          if p + 12 <= rec_end
            off, seg, instr_sz, ti = raw.unpack("VvvV", offset: p)
            rva = fast_rva(seg, off, ctx)
            if rva && rva.positive?
              tid = canon.call(ti)
              heap_alloc_sites_map[rva] ||= [rva, instr_sz, tid] if tid && tid.positive?
            end
          end
        when RAW_S_BLOCK32, RAW_S_WITH32, RAW_S_MANSLOT, RAW_S_SEPCODE
          if cur_proc
            scope_stack << :block
          elsif non_proc_depth.positive?
            non_proc_depth += 1
          end
        when RAW_S_THUNK32
          if cur_proc
            scope_stack << :thunk
          else
            if p + 21 < rec_end
              off, seg, len, ord_u8 = raw.unpack("VvvC", offset: p + 12)
              rva = fast_rva(seg, off, ctx)
              if rva && rva.positive?
                tname = raw_zstring(raw, p + 21, rec_end)
                ns, short = self.class.split_cpp_name(tname)
                thunks[rva] ||= {
                  rva:        rva,
                  size:       len,
                  name:       tname,
                  short_name: short,
                  namespace:  ns,
                  ordinal:    PDB::CodeView::SymbolPayloads::Thunk32::Ordinal.decode(ord_u8).to_s
                }
              end
            end
            non_proc_depth = 1
          end
        when RAW_S_FILESTATIC
          if cur_proc && inline_depth.zero? && p + 10 < rec_end
            ti = raw.unpack1("V", offset: p)
            fl = raw.unpack1("v", offset: p + 8)
            cur_local = {
              name:          raw_zstring(raw, p + 10, rec_end),
              type_index:    ti,
              is_param:      (fl & 0x1) != 0,
              is_opt_out:    (fl & 0x100) != 0,
              fp_offset:     nil,
              fp_rel_off:    nil,
              reg_rel_reg:   nil,
              reg_rel_off:   nil,
              reg_rel_first: nil,
              best_reg:      nil,
              best_reg_rel:  nil,
              fallback_reg:  nil
            }
            proc_s_locals << cur_local
          end
        when RAW_S_REGISTER
          if cur_proc && inline_depth.zero? && p + 6 < rec_end
            ti, reg = raw.unpack("Vv", offset: p)
            proc_vars << {
              name:     raw_zstring(raw, p + 6, rec_end),
              type_id:  canon.call(ti),
              storage:  "register",
              register: map_register(machine, reg)
            }
          end
        when RAW_S_BPREL32
          if cur_proc && inline_depth.zero? && p + 8 < rec_end
            off, ti = raw.unpack("l<V", offset: p)
            proc_vars << {
              name:    raw_zstring(raw, p + 8, rec_end),
              type_id: canon.call(ti),
              storage: "bprel",
              offset:  off
            }
          end
        when RAW_S_GDATA32, RAW_S_LDATA32, RAW_S_GTHREAD32, RAW_S_LTHREAD32
          if p + 10 < rec_end
            ti = raw.unpack1("V", offset: p)
            off = raw.unpack1("V", offset: p + 4)
            seg = raw.unpack1("v", offset: p + 8)
            scope = case raw_kind
                    when RAW_S_GDATA32   then "global"
                    when RAW_S_LDATA32   then "local"
                    when RAW_S_GTHREAD32 then "tls_global"
                    when RAW_S_LTHREAD32 then "tls_local"
                    end
            state[:mod_globals] << {
              name:       raw_zstring(raw, p + 10, rec_end),
              type_index: ti,
              offset:     off,
              segment:    seg,
              scope:      scope
            }
          end
        when RAW_S_UDT
          if p + 4 < rec_end
            ti = raw.unpack1("V", offset: p)
            state[:mod_udts] << { name: raw_zstring(raw, p + 4, rec_end), type_index: ti }
          end
        when RAW_S_CONSTANT
          const_payload = PDB::CodeView::SymbolPayloads::Constant.load(raw, offset: p, limit: rec_end - p)
          state[:mod_constants] << Struct.new(:payload).new(const_payload) if const_payload
        end
      end

      if cur_proc
        finalize_raw_proc(cur_proc, proc_s_locals, proc_vars, proc_labels, machine, canon, functions, ctx)
        if frag_files && (cls_ti = cur_proc_class_type_id(cur_proc[:type_index]))
          fname = frag_files[(cur_proc[:segment] << 32) | cur_proc[:offset]]
          if fname
            cid = state[:canonical_map][cls_ti] || cls_ti
            state[:class_file_counts][cid][fname] += 1
          end
        end
      end
    end

    def extract_frame_flags_bits(fl)
      out = []
      out << "naked" if (fl & 0x0080) != 0
      out << "has_seh" if (fl & 0x0040) != 0
      out << "has_eh" if (fl & 0x0010) != 0
      out << "async_eh" if (fl & 0x0200) != 0
      out << "has_alloca" if (fl & 0x0001) != 0
      out << "has_setjmp" if (fl & 0x0002) != 0
      out << "has_longjmp" if (fl & 0x0004) != 0
      out << "has_inline_asm" if (fl & 0x0008) != 0
      out << "was_inlined" if (fl & 0x0800) != 0
      out << "gs_check" if (fl & 0x1000) != 0
      out << "guard_cf" if (fl & 0x20_0000) != 0
      out.empty? ? nil : out
    end

    def cur_proc_class_type_id(type_index)
      rec = @pdb.tpi_stream[type_index]
      return nil unless rec && rec.kind == :mfunction && rec.payload

      ct = rec.payload.class_type
      (ct && ct.positive?) ? ct : nil
    end

    def emit_inline_site_row(state, rva, len, inlinee_name, fid, line_raw)
      idx_map = state[:inlinee_idx_by_name]
      inlinee_idx = idx_map[inlinee_name]
      if inlinee_idx.nil?
        inlinee_idx = state[:inlinee_names].size
        idx_map[inlinee_name] = inlinee_idx
        state[:inlinee_names] << inlinee_name
      end

      ln = line_raw.to_i
      ln = 0 if ln <= 0 || ln == 0xFEEFEE || ln == 0xF00F00
      clamped_len = (len && len.positive?) ? [len, 0x1000].min : 0

      if (io = state[:inlines_io])
        pkey = (rva << 24) | inlinee_idx
        return unless state[:seen_inline_keys].add?(pkey)

        io.write(",") if state[:inline_count].positive?
        io.write("[#{rva},#{clamped_len},#{inlinee_idx},#{fid},#{ln}]")
        state[:inline_count] += 1
      else
        key = [rva, inlinee_idx]
        imap = state[:inline_sites_map]
        return if imap.key?(key)

        imap[key] = [rva, clamped_len, inlinee_idx, fid, ln]
        state[:inline_count] += 1
      end
    end

    def finalize_raw_proc(proc_h, s_locals, raw_vars, proc_labels, machine, canon, functions, ctx)
      rva = fast_rva(proc_h[:segment], proc_h[:offset], ctx)
      return unless rva && rva.positive?

      vars = merge_raw_s_locals(s_locals, raw_vars, machine, canon)
      name = proc_h[:name]
      ns, short = self.class.split_cpp_name(name)
      sig_tid = canon.call(proc_h[:type_index])

      params, locals, this_eliminated, this_register = partition_proc_vars(vars, sig_tid, proc_h[:frame_size], machine, canon)

      entry = {
        rva:        rva,
        size:       proc_h[:code_size],
        name:       name,
        short_name: short,
        namespace:  ns,
        scope:      proc_h[:scope],
        type_id:    sig_tid
      }
      entry[:frame_size] = proc_h[:frame_size] if proc_h[:frame_size]
      entry[:frame_flags] = proc_h[:frame_flags] if proc_h[:frame_flags]
      entry[:frame_local_base] = proc_h[:frame_local_base] if proc_h[:frame_local_base]
      entry[:frame_param_base] = proc_h[:frame_param_base] if proc_h[:frame_param_base]
      entry[:no_return] = true if proc_h[:no_return]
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

    def merge_raw_s_locals(s_locals, raw_vars, machine, canon)
      return raw_vars if s_locals.empty?

      regrel_by_name = Hash.new { |h, k| h[k] = [] }
      remaining_raw = []
      raw_vars.each do |rv|
        if rv[:storage] == "stack" && rv[:name] && !rv[:name].empty?
          regrel_by_name[rv[:name]] << rv
        else
          remaining_raw << rv
        end
      end

      resolved = []
      s_locals.each do |sl|
        is_param = sl[:is_param]
        tid = canon.call(sl[:type_index])
        name = sl[:name]
        rr_list = regrel_by_name[name]
        rr = rr_list&.first

        chosen = if sl[:fp_offset]
                   { storage: "fp_rel", offset: sl[:fp_offset], first_use_offset: sl[:fp_rel_off] }
                 elsif sl[:reg_rel_off]
                   { storage: "stack", register: map_register(machine, sl[:reg_rel_reg]), offset: sl[:reg_rel_off], first_use_offset: sl[:reg_rel_first] }
                 elsif (is_param || @include_reg_locals) && (reg_id = sl[:best_reg] || (is_param ? sl[:fallback_reg] : nil))
                   { storage: "register", register: map_register(machine, reg_id), first_use_offset: sl[:best_reg_rel] }
                 end

        if chosen.nil?
          if rr
            rr_list.shift
            chosen = { storage: "stack", register: rr[:register], offset: rr[:offset] }
          elsif is_param && sl[:is_opt_out]
            chosen = { dead: true }
          else
            next
          end
        elsif rr
          if chosen[:storage] == "register"
            rr_list.shift
            chosen[:offset] = rr[:offset] if is_param && rr[:offset]
          elsif chosen[:storage] == "fp_rel" && chosen[:offset] == rr[:offset]
            rr_list.shift
          end
        end

        entry = { name: name, type_id: tid, is_param: is_param }
        entry[:storage] = chosen[:storage] if chosen[:storage]
        entry[:register] = chosen[:register] if chosen[:register]
        entry[:offset] = chosen[:offset] if chosen[:offset]
        entry[:first_use_offset] = chosen[:first_use_offset] if chosen[:first_use_offset]
        entry[:dead] = true if chosen[:dead]
        resolved << entry
      end

      regrel_by_name.each_value { |list| resolved.concat(list) }
      resolved.concat(remaining_raw)
      resolved
    end

    def scan_object_module(mod, machine, canon, state)
      checksums = mod.respond_to?(:file_checksums) ? mod.file_checksums : nil
      frag_files = state[:collect_type_sources] ? build_module_frag_files(mod, state[:names]) : nil
      inlinee_subs = @include_inlines && mod.respond_to?(:inlinee_lines) ? mod.inlinee_lines : []

      if @include_lines && mod.respond_to?(:line_fragments)
        collect_module_lines_obj(mod, checksums, state)
      end

      cur_proc = nil
      cur_frameproc = nil
      cur_local = nil
      proc_s_locals = []
      proc_vars = []
      proc_labels = []
      scope_stack = []
      inline_depth = 0
      non_proc_depth = 0

      mod.symbols.each do |sym|
        kind = sym.kind
        cur_local = nil if cur_local && !DEFRANGE_KINDS.include?(kind)

        case kind
        when :s_gproc32, :s_lproc32, :s_gproc32_id, :s_lproc32_id
          if cur_proc.nil?
            cur_proc = sym
            cur_frameproc = nil
            cur_local = nil
            proc_s_locals = []
            proc_vars = []
            proc_labels = []
            scope_stack = [:proc]
            inline_depth = 0
          else
            scope_stack << :nested_proc
          end
        when :s_frameproc
          if cur_proc && scope_stack.size == 1 && sym.payload
            cur_frameproc = sym.payload
          end
        when :s_thunk32
          if cur_proc
            scope_stack << :thunk
          else
            emit_thunk(sym, state[:thunks])
            non_proc_depth = 1
          end
        when :s_inlinesite, :s_inlinesite2
          if cur_proc
            scope_stack << :inline
            inline_depth += 1
            if @include_inlines
              record_inline_site_obj(sym.payload, cur_proc.payload, inlinee_subs, checksums, state)
            end
          elsif non_proc_depth.positive?
            non_proc_depth += 1
          end
        when :s_block32, :s_with32, :s_manslot, :s_sepcode
          if cur_proc
            scope_stack << :block
          elsif non_proc_depth.positive?
            non_proc_depth += 1
          end
        when :s_end, :s_inlinesite_end
          if cur_proc
            popped = scope_stack.pop
            inline_depth -= 1 if popped == :inline && inline_depth.positive?
            if scope_stack.empty?
              finalize_and_emit_proc(
                cur_proc, proc_s_locals, proc_vars, cur_frameproc, proc_labels,
                machine, canon, state[:functions]
              )
              record_proc_class_file(cur_proc, state[:canonical_map], frag_files, state[:class_file_counts]) if state[:collect_type_sources]
              cur_proc = nil
              cur_frameproc = nil
              cur_local = nil
              proc_s_locals = []
              proc_vars = []
              proc_labels = []
              inline_depth = 0
            end
          elsif non_proc_depth.positive?
            non_proc_depth -= 1
          end
        when :s_local, :s_filestatic
          if cur_proc && inline_depth.zero? && sym.payload
            lp = sym.payload
            cur_local = {
              name:       lp.name.to_s,
              type_index: lp.type_index,
              flags:      lp.flags,
              defranges:  []
            }
            proc_s_locals << cur_local
          end
        when :s_defrange_register
          if cur_local && sym.payload
            dp = sym.payload
            cur_local[:defranges] << {
              kind:      :reg,
              register:  dp.register,
              seg:       dp.range.section_start,
              off_start: dp.range.offset_start,
              len:       dp.range.length
            }
          end
        when :s_defrange_framepointer_rel_full_scope
          if cur_local && sym.payload
            cur_local[:defranges] << { kind: :fp_rel, offset: sym.payload.offset, full: true }
          end
        when :s_defrange_framepointer_rel
          if cur_local && sym.payload
            dp = sym.payload
            cur_local[:defranges] << {
              kind:      :fp_rel,
              offset:    dp.offset,
              seg:       dp.range.section_start,
              off_start: dp.range.offset_start,
              len:       dp.range.length
            }
          end
        when :s_defrange_register_rel
          if cur_local && sym.payload && !sym.payload.spilled_udt_member?
            dp = sym.payload
            cur_local[:defranges] << {
              kind:      :reg_rel,
              register:  dp.base_register,
              offset:    dp.base_pointer_offset,
              seg:       dp.range.section_start,
              off_start: dp.range.offset_start,
              len:       dp.range.length
            }
          end
        when :s_defrange_subfield_register
          nil
        when :s_register
          if cur_proc && inline_depth.zero?
            p = sym.payload
            proc_vars << {
              name:     p.name.to_s,
              type_id:  canon.call(p.type_index),
              storage:  "register",
              register: map_register(machine, p.register)
            }
          end
        when :s_regrel32
          if cur_proc && inline_depth.zero?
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
          if cur_proc && inline_depth.zero?
            p = sym.payload
            proc_vars << {
              name:    p.name.to_s,
              type_id: canon.call(p.type_index),
              storage: "bprel",
              offset:  p.offset
            }
          end
        when :s_callsiteinfo
          record_call_site(sym.payload, canon, state[:call_sites_map])
        when :s_heapallocsite
          record_heap_alloc_site(sym.payload, canon, state[:heap_alloc_sites_map])
        when :s_label32
          p = sym.payload
          if p
            lname = p.name.to_s
            if !lname.empty? && !lname.start_with?("$")
              rva = @resolver.segment_offset_to_rva(p.segment, p.offset)
              if rva && rva.positive?
                target = cur_proc ? proc_labels : state[:top_labels_raw]
                target << { rva: rva, name: lname }
              end
            end
          end
        when :s_gdata32, :s_ldata32, :s_gthread32, :s_lthread32
          state[:mod_globals] << sym
        when :s_udt
          state[:mod_udts] << sym
        when :s_constant
          state[:mod_constants] << sym
        end
      end

      if cur_proc
        finalize_and_emit_proc(
          cur_proc, proc_s_locals, proc_vars, cur_frameproc, proc_labels,
          machine, canon, state[:functions]
        )
        record_proc_class_file(cur_proc, state[:canonical_map], frag_files, state[:class_file_counts]) if state[:collect_type_sources]
      end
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
        rk = rec.kind
        next unless rk == :udt_mod_src_line || rk == :udt_src_line

        if rec.respond_to?(:raw_data) && (rd = rec.raw_data) && rd.bytesize >= 12
          udt_type, source_file_id, line_number = rd.unpack("VVV")
        else
          p = rec.payload
          next unless p

          udt_type = p.udt_type
          source_file_id = p.source_file_id
          line_number = p.line_number
        end

        cid = canonical_map[udt_type] || udt_type
        existing = sources[cid]
        next if existing && existing[:is_header]

        raw_path = resolve_ipi_source_path(ipi, names, source_file_id, names_first: rk == :udt_mod_src_line)
        next if raw_path.nil? || raw_path.empty?

        is_hdr = HEADER_EXT_RE.match?(raw_path)
        next if existing && !is_hdr

        sources[cid] = {
          file:      raw_path,
          line:      line_number,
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
      out << "has_eh" if fl.respond_to?(:has_eh) && fl.has_eh
      out << "async_eh" if fl.respond_to?(:async_eh) && fl.async_eh
      out << "has_alloca" if fl.respond_to?(:has_alloca) && fl.has_alloca
      out << "has_setjmp" if fl.respond_to?(:has_setjmp) && fl.has_setjmp
      out << "has_longjmp" if fl.respond_to?(:has_longjmp) && fl.has_longjmp
      out << "has_inline_asm" if fl.respond_to?(:has_inline_asm) && fl.has_inline_asm
      out << "was_inlined" if fl.respond_to?(:was_inlined) && fl.was_inlined
      out << "gs_check" if fl.respond_to?(:gs_check) && fl.gs_check
      out << "guard_cf" if fl.respond_to?(:guard_cf) && fl.guard_cf
      out.empty? ? nil : out
    end

    def extract_frame_bases(fp, machine)
      fl = fp.respond_to?(:flags) ? fp.flags : nil
      return [nil, nil] unless fl && fl.respond_to?(:encoded_local_base)

      [
        map_frame_base(machine, fl.encoded_local_base),
        map_frame_base(machine, fl.respond_to?(:encoded_param_base) ? fl.encoded_param_base : 0)
      ]
    end

    def map_frame_base(machine, encoded)
      return nil if encoded.nil? || encoded.zero?

      if machine == "amd64"
        { 1 => "rsp", 2 => "rbp", 3 => "r13" }[encoded]
      elsif machine == "x86"
        { 1 => "vframe", 2 => "ebp", 3 => "ebx" }[encoded]
      end
    end

    def finalize_and_emit_proc(sym, s_locals, raw_vars, frameproc, proc_labels, machine, canon, functions)
      p = sym.payload
      return unless p

      frame_size = frameproc ? frameproc.frame_size : nil
      frame_flags = frameproc ? extract_frame_flags(frameproc) : nil
      frame_local_base, frame_param_base = frameproc ? extract_frame_bases(frameproc, machine) : [nil, nil]
      vars = merge_s_locals_and_legacy_vars(p, s_locals, raw_vars, machine, canon)

      emit_proc(
        sym, vars, frame_size, frame_flags, frame_local_base, frame_param_base,
        proc_labels, machine, canon, functions
      )
    end

    def merge_s_locals_and_legacy_vars(proc_payload, s_locals, raw_vars, machine, canon)
      return raw_vars if s_locals.empty?

      regrel_by_name = Hash.new { |h, k| h[k] = [] }
      remaining_raw = []
      raw_vars.each do |rv|
        if rv[:storage] == "stack" && rv[:name] && !rv[:name].empty?
          regrel_by_name[rv[:name]] << rv
        else
          remaining_raw << rv
        end
      end

      proc_seg = proc_payload.segment
      proc_off = proc_payload.offset
      proc_len = proc_payload.code_size
      resolved = []

      s_locals.each do |sl|
        flags = sl[:flags] || 0
        is_param = (flags & 0x1) != 0
        is_opt_out = (flags & 0x100) != 0
        tid = canon.call(sl[:type_index])
        name = sl[:name].to_s

        chosen = pick_primary_defrange(sl[:defranges], proc_seg, proc_off, proc_len, machine, is_param)
        rr_list = regrel_by_name[name]
        rr = rr_list&.first

        if chosen.nil?
          if rr
            rr_list.shift
            chosen = {
              storage:  "stack",
              register: rr[:register],
              offset:   rr[:offset]
            }
          elsif is_param && is_opt_out
            chosen = { dead: true }
          else
            next
          end
        elsif rr
          if chosen[:storage] == "register"
            rr_list.shift
            chosen[:offset] = rr[:offset] if is_param && rr[:offset]
          elsif chosen[:storage] == "fp_rel" && chosen[:offset] == rr[:offset]
            rr_list.shift
          end
        end

        entry = {
          name:     name,
          type_id:  tid,
          is_param: is_param
        }
        entry[:storage] = chosen[:storage] if chosen[:storage]
        entry[:register] = chosen[:register] if chosen[:register]
        entry[:offset] = chosen[:offset] if chosen[:offset]
        entry[:first_use_offset] = chosen[:first_use_offset] if chosen[:first_use_offset]
        entry[:dead] = true if chosen[:dead]
        resolved << entry
      end

      regrel_by_name.each_value { |list| resolved.concat(list) }
      resolved.concat(remaining_raw)
      resolved
    end

    def pick_primary_defrange(defranges, proc_seg, proc_off, proc_len, machine, is_param)
      return nil if defranges.nil? || defranges.empty?

      fp = defranges.find { |d| d[:kind] == :fp_rel }
      if fp
        res = { storage: "fp_rel", offset: fp[:offset] }
        if !fp[:full] && fp[:seg] == proc_seg
          rel = fp[:off_start] - proc_off
          res[:first_use_offset] = rel if rel >= 0 && (proc_len.zero? || rel < proc_len)
        end
        return res
      end

      rr = defranges.find { |d| d[:kind] == :reg_rel }
      if rr
        res = { storage: "stack", register: map_register(machine, rr[:register]), offset: rr[:offset] }
        if rr[:seg] == proc_seg
          rel = rr[:off_start] - proc_off
          res[:first_use_offset] = rel if rel >= 0 && (proc_len.zero? || rel < proc_len)
        end
        return res
      end

      return nil unless is_param || @include_reg_locals

      reg_ranges = defranges.select { |d| d[:kind] == :reg }
      return nil if reg_ranges.empty?

      best = nil
      best_rel = nil
      reg_ranges.each do |dr|
        rel = (dr[:seg] == proc_seg) ? (dr[:off_start] - proc_off) : nil
        next unless rel && rel >= 0 && (proc_len.zero? || rel < proc_len)

        if best.nil? || rel < best_rel
          best = dr
          best_rel = rel
        end
      end

      if best.nil?
        return nil unless is_param

        best = reg_ranges.first
        best_rel = nil
      end

      res = { storage: "register", register: map_register(machine, best[:register]) }
      res[:first_use_offset] = best_rel if best_rel
      res
    end

    def emit_proc(sym, vars, frame_size, frame_flags, frame_local_base, frame_param_base, proc_labels, machine, canon, functions)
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
      entry[:frame_local_base] = frame_local_base if frame_local_base
      entry[:frame_param_base] = frame_param_base if frame_param_base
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
      params.each { |v| v&.delete(:is_param) }
      locals.each { |v| v&.delete(:is_param) }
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
      return false if var[:is_param] == false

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
      return true if var[:is_param] == true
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

    def unwrap_call_signature_ti(ti, canon)
      tpi = @pdb.tpi_stream
      return nil unless tpi && ti && ti >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      seen = Set.new
      cur = ti
      while cur && cur >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN && !seen.include?(cur)
        seen << cur
        rec = tpi[cur]
        return nil unless rec && rec.payload

        case rec.kind
        when :procedure, :mfunction
          return canon.call(rec.type_index)
        when :pointer
          cur = rec.payload.pointee_type
        when :modifier
          cur = rec.payload.modified_type
        else
          return nil
        end
      end
      nil
    end

    def record_call_site(payload, canon, call_sites_map)
      return unless payload

      rva = @resolver.segment_offset_to_rva(payload.segment, payload.offset)
      return unless rva && rva.positive?

      sig_cid = unwrap_call_signature_ti(payload.type_index, canon)
      return unless sig_cid

      call_sites_map[rva] ||= sig_cid
    end

    def record_heap_alloc_site(payload, canon, heap_alloc_sites_map)
      return unless payload

      rva = @resolver.segment_offset_to_rva(payload.call_site_section, payload.call_site_offset)
      return unless rva && rva.positive?

      tid = canon.call(payload.type_index)
      return unless tid && tid.positive?

      heap_alloc_sites_map[rva] ||= [rva, payload.call_instruction_size, tid]
    end

    def record_inline_site_obj(payload, proc_payload, inlinee_subs, checksums, state)
      return unless payload && proc_payload

      inlinee_id = payload.inlinee_id
      inlinee_name = resolve_inlinee_name(inlinee_id, state[:ipi], state[:canonical_map], state[:inlinee_name_cache])
      return if inlinee_name.nil? || inlinee_name.empty?

      iel = nil
      inlinee_subs.each do |sub|
        iel = sub.at_inlinee(inlinee_id)
        break if iel
      end

      entries = payload.line_entries(
        parent_code_offset: proc_payload.offset,
        file_id:            iel&.file_id,
        start_line:         iel&.source_line_num || 0
      )
      first = entries.find { |e| e[:offset] }
      return unless first

      rva = @resolver.segment_offset_to_rva(proc_payload.segment, first[:offset])
      return unless rva && rva.positive?

      fid = register_source_file_from_offset(first[:file_id], checksums, state[:names], state[:source_files], state[:file_id_by_key]) || -1
      emit_inline_site_row(state, rva, first[:length], inlinee_name, fid, first[:line])
    end

    def collect_module_lines_obj(mod, checksums, state)
      names = state[:names]
      has_omap = state[:fast_rva_ctx][:has_omap]
      source_files = state[:source_files]
      file_id_by_key = state[:file_id_by_key]
      seen_line_pages = state[:seen_line_pages]

      mod.line_fragments.each do |frag|
        frag_seg = frag.header.reloc_segment
        frag_off = frag.header.reloc_offset
        frag_len = frag.header.code_size
        frag_rva = @resolver.segment_offset_to_rva(frag_seg, frag_off, omap: false)
        next unless frag_rva

        frag.blocks.each do |blk|
          fid = register_source_file_from_offset(
            blk.header.file_checksum_offset, checksums, names, source_files, file_id_by_key
          )
          next unless fid

          lines = blk.lines
          lines.each_with_index do |ln, idx|
            rva = if has_omap
                    @resolver.segment_offset_to_rva(frag_seg, frag_off + ln.offset, omap: true)
                  else
                    frag_rva + ln.offset
                  end
            next unless rva && rva.positive? && mark_seen_line_rva(rva, seen_line_pages)

            next_off = idx + 1 < lines.size ? lines[idx + 1].offset : frag_len
            len = next_off - ln.offset
            len = 4 if len <= 0
            len = 0x1000 if len > 0x1000
            emit_line_entry(rva, len, fid, ln.start_line, state)
          end
        end
      end
    end

    def mark_seen_line_rva(rva, seen_pages)
      page_idx = rva >> 16
      page = (seen_pages[page_idx] ||= ("\0".b * 8192))
      low = rva & 0xFFFF
      byte_idx = low >> 3
      mask = 1 << (low & 7)
      b = page.getbyte(byte_idx)
      return false unless (b & mask).zero?

      page.setbyte(byte_idx, b | mask)
      true
    end

    def emit_line_entry(rva, len, fid, start_line, state)
      if (io = state[:lines_io])
        io.write(",") if state[:line_count].positive?
        io.write("[#{rva},#{len},#{fid},#{start_line}]")
      else
        state[:line_entries] << [rva, len, fid, start_line]
      end
      state[:line_count] += 1
    end

    def resolve_inlinee_name(inlinee_id, ipi, canonical_map, cache)
      return cache[inlinee_id] if cache.key?(inlinee_id)
      return (cache[inlinee_id] = nil) unless ipi && inlinee_id && inlinee_id >= PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      rec = ipi[inlinee_id]
      return (cache[inlinee_id] = nil) unless rec && rec.payload

      p = rec.payload
      result = case rec.kind
               when :mfunc_id
                 cls_name = type_name_for_ti(canonical_map[p.parent_type] || p.parent_type) ||
                            type_name_for_ti(p.parent_type)
                 mname = p.name.to_s
                 cls_name && !cls_name.empty? ? "#{cls_name}::#{mname}" : mname
               when :func_id
                 scope = resolve_ipi_scope(p.parent_scope, ipi)
                 fname = p.name.to_s
                 scope && !scope.empty? ? "#{scope}::#{fname}" : fname
               when :string_id
                 p.text.to_s
               end
      cache[inlinee_id] = result
    end

    def resolve_ipi_scope(scope_id, ipi)
      return nil if scope_id.nil? || scope_id < PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      rec = ipi[scope_id]
      return nil unless rec && rec.payload

      case rec.kind
      when :string_id
        rec.payload.text.to_s
      when :func_id
        parent = resolve_ipi_scope(rec.payload.parent_scope, ipi)
        parent && !parent.empty? ? "#{parent}::#{rec.payload.name}" : rec.payload.name.to_s
      end
    end

    def type_name_for_ti(ti)
      return nil if ti.nil? || ti < PDB::TpiStream::TYPE_INDEX_BEGIN_MIN

      rec = @pdb.tpi_stream&.[](ti)
      return nil unless rec && rec.payload && rec.payload.respond_to?(:name)

      name = rec.payload.name.to_s
      name.empty? ? nil : name
    end

    def register_source_file_from_offset(chk_offset, checksums, names, source_files, file_id_by_key)
      return nil unless chk_offset && checksums && names

      chk = checksums.at_offset(chk_offset)
      return nil unless chk

      raw_path = names.string_at(chk.file_name_offset)
      return nil if raw_path.nil? || raw_path.empty?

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
      fid
    end
  end
end
