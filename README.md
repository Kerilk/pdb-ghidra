# pdb-ghidra

Two-stage Microsoft PDB -> Ghidra pipeline built on [`ruby-pdb`](https://github.com/Kerilk/ruby-pdb), bypassing Ghidra's C header parser limitations (`CParser`, C++ nested types/templates, anonymous structs/unions, explicit offsets, big-endian bitfields, and VC8 split-`LF_FIELDLIST` seam corruption).

## Architecture

1. **Ruby IR Exporter (`exporter/`)**:
   - Uses `ruby-pdb` (`~> 0.1`) to repair split-`LF_FIELDLIST` corruption, deduplicate/resolve forward references to canonical TPI records, preserve exact offsets/bitfields/base classes/vftable slots/varargs, split C++ namespaces cleanly outside `<...>` templates, extract type source/header locations (`IPI` `LF_UDT_MOD_SRC_LINE`/`LF_UDT_SRC_LINE` on modern PDBs, or heuristic C13 method attribution on older PDBs), extract function signatures + parameter names/registers + typed globals + publics, and normalize C13 source/line mappings into a versioned JSON IR (`schema_version: 1`).
2. **Ghidra Java Importer (`ghidra/`)**:
   - Modular `GhidraScript` (`ImportPdbIr.java` + `pdbir/*.java`) using Ghidra's bundled Gson:
     - Two-pass `DataTypeManager` import with exact PDB layout population, inferred natural/SIMD/`__declspec(align(N))` alignment propagation, verified safe struct packing (hiding alignment padding without shifting offsets), deterministic `_anon_*` types (hybrid flattening of anonymous structs inside structs, explicit named types inside unions), big-endian/little-endian bitfields (`insertBitFieldAt`), flattened `*__vftable` inheritance, and optional header/source folder grouping (`/PDB/<file.ext>/<namespace>/...`, enabled by default for modern IPI PDBs and opt-in for older PDBs).
     - `SymbolTable` / `FunctionManager` import with `GhidraClass` hierarchy, `__thiscall` + varargs calling convention mapping, typed parameters, typed globals, and `MicrosoftDemangler`-demangled public symbols (including `??_C@_` string literals).
     - `SourceFileManager` import for C13 source file checksums and address-to-line entries (Ghidra 11.2+ / 12.x).
3. **Headless Wrapper (`scripts/build_ghidra_project.sh`)**:
   - Runs `pdb-export-ghidra` and Ghidra `analyzeHeadless` in one command.
4. **Xbox 360 Xenon / VMX128 Processor Module (`ghidra-xenon/`)**:
   - Adds the `PowerPC:BE:64:Xenon-32addr` language and Xbox 360 `.cspec` (`v2`–`v13` vector ABI, `r1+0x54` stack save area, non-volatile `v14`–`v127`) with full VMX128 disassembly & p-code lifting (`lvx128`/`stvx128`/`vpermwi128`/`vrlimi128`/`vmsum3fp128`/`dcbz128`, etc.).

## Requirements

- Ruby `>= 3.1` with `ruby-pdb` (`~> 0.1`):
  ```bash
  gem install ruby-pdb -v '~> 0.1'
  ```
- Ghidra `12.x` (tested against Ghidra `12.2` + JDK `25`) and any required binary loader extension (e.g. `XEXLoaderWV` for Xbox 360 `.xex`).

## Usage

### 0. (Optional, Xbox 360) Build & Install `GhidraXenon`
Prebuilt `GhidraXenon-ghidra-<version>.zip` archives are attached automatically to GitHub Releases for Ghidra GUI installation (`File -> Install Extensions...`), or you can build locally against your installed Ghidra:
```bash
scripts/build_xenon_extension.sh --zip ./GhidraXenon.zip
```
This derives `ppc_64_xenon.pspec`, compiles `ppc_64_xenon_be.sla` against your installed Ghidra `PowerPC` `.sinc` files, installs `GhidraXenon` into `$GHIDRA_HOME/Ghidra/Extensions/GhidraXenon`, and writes an installable `GhidraXenon.zip` (for Ghidra GUI: `File -> Install Extensions...`).

### 1. Export PDB IR
```bash
exporter/bin/pdb-export-ghidra path/to/game.pdb -o game.pdb-ir.json
```

### 2. Import in Ghidra GUI
- Add `ghidra/` to Script Manager's script directories (`Script Directories`), open your loaded program (optionally run `SwitchToXenon.java` first for Xbox 360), run `ImportPdbIr.java`, and select `game.pdb-ir.json` (pass `--group-by-file` / `--no-group-by-file` when invoking headlessly to override auto folder grouping).

### 3. Build a Ghidra project headlessly
```bash
scripts/build_ghidra_project.sh path/to/default.xex path/to/game.pdb ./projects my_proj --xenon
```
Optional flags: `--xenon`, `--analyze`, `--no-lines`, `--no-flatten`, `--group-by-file`, `--no-group-by-file`, `--ir-out PATH`.

## Notes / Future Work

- **Compiland provenance (`S_OBJNAME` / `S_COMPILE2`)**: Not yet surfaced in Ghidra (e.g., grouping or tagging functions by `.obj` / `.lib` origin such as game code vs. CRT/SDK libraries); tracked for a future design decision.
- **Modern-PDB-only symbol records**: `S_LOCAL` + `S_DEFRANGE_*` variable location ranges, `S_INLINESITE` / `S_INLINESITE2` inline call sites, and `S_GTHREAD32` / `S_LTHREAD32` TLS globals are not yet imported.

## License & Attribution

- `pdb-ghidra` (including all original Xbox 360 Xenon / VMX128 definitions) is licensed under the BSD 3-Clause License (`LICENSE`).
- The packaged `GhidraXenon` extension builds against and redistributes derived/modified files from Ghidra's PowerPC processor module (National Security Agency, Apache License 2.0); `LICENSE-APACHE-2.0.txt` and `NOTICE` are bundled in the extension archive.
