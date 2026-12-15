# pdb-ghidra

Two-stage Microsoft PDB -> Ghidra pipeline built on [`ruby-pdb`](https://github.com/Kerilk/ruby-pdb), bypassing Ghidra's C header parser limitations (`CParser`, C++ nested types/templates, anonymous structs/unions, explicit offsets, big-endian bitfields, and VC8 split-`LF_FIELDLIST` seam corruption).

## Architecture

1. **Ruby IR Exporter (`exporter/`)**:
   - Uses `ruby-pdb` (`~> 0.1`) with single-pass uncached module streaming and streamed JSON output (`schema_version: 1`) so multi-hundred-MB / GB-scale modern PDBs export cleanly: repairs split-`LF_FIELDLIST` corruption, deduplicates/resolves forward references to canonical TPI records, preserves exact offsets/bitfields/base classes/vftable slots/varargs, splits C++ namespaces cleanly outside `<...>` templates, extracts type source/header locations (`IPI` `LF_UDT_MOD_SRC_LINE`/`LF_UDT_SRC_LINE` on modern PDBs, or heuristic C13 method attribution on older PDBs), decodes `S_LOCAL` + `S_DEFRANGE_*` live variable ranges, `S_CALLSITEINFO` indirect call sites, `S_HEAPALLOCSITE` typed heap allocations, `S_INLINESITE`/`S_INLINESITE2` + IPI `LF_FUNC_ID`/`LF_MFUNC_ID` inline sites, `S_GTHREAD32`/`S_LTHREAD32` TLS globals, `S_FRAMEPROC` flags/base pointers, OMAP-translated RVAs, and C13 source/line mappings.
2. **Ghidra Java Importer (`ghidra/`)**:
   - Streaming `JsonReader` `GhidraScript` (`ImportPdbIr.java` + `pdbir/*.java`) using Ghidra's bundled Gson:
     - Two-pass `DataTypeManager` import with exact PDB layout population, inferred natural/SIMD/`__declspec(align(N))` alignment propagation, verified safe struct packing (hiding alignment padding without shifting offsets), deterministic `_anon_*` types (hybrid flattening of anonymous structs inside structs, explicit named types inside unions), big-endian/little-endian bitfields (`insertBitFieldAt`), flattened `*__vftable` inheritance, and optional header/source folder grouping (`/PDB/<file.ext>/<namespace>/...`, enabled by default for modern IPI PDBs and opt-in for older PDBs).
     - `SymbolTable` / `FunctionManager` import with `GhidraClass` hierarchy, `__thiscall` + varargs calling convention mapping, typed parameters, x64/PPC stack & register locals, TLS template globals, `S_CALLSITEINFO` / `S_HEAPALLOCSITE` call signature overrides (`HighFunctionDBUtil.writeOverride`), `[inlined]` `PRE` comments, and `MicrosoftDemangler`-demangled public symbols (including `??_C@_` string literals).
     - `SourceFileManager` import for C13 source file checksums and address-to-line entries (Ghidra 11.2+ / 12.x).
3. **Headless Wrappers (`scripts/pdb_to_gzf.sh`, `scripts/build_ghidra_project.sh`)**:
   - `pdb_to_gzf.sh` runs `pdb-export-ghidra`, `analyzeHeadless`, and `ExportGzf.java` in one command to produce a standalone `.gzf` archive (or `build_ghidra_project.sh` to keep the `.gpr`/`.rep` project directory).
4. **Xbox 360 Xenon / VMX128 Processor Module (`ghidra-xenon/`)**:
   - Adds the `PowerPC:BE:64:Xenon-32addr` language and Xbox 360 `.cspec` (`v2`–`v13` vector ABI, `r1+0x54` stack save area, non-volatile `v14`–`v127`) with full VMX128 disassembly & p-code lifting (`lvx128`/`stvx128`/`vpermwi128`/`vrlimi128`/`vmsum3fp128`/`dcbz128`, etc.).

## Requirements

- Ruby `>= 3.1` with `ruby-pdb` (`~> 0.1`):
  ```bash
  gem install ruby-pdb -v '~> 0.1'
  ```
- Ghidra `12.x` (tested against Ghidra `12.2` + JDK `25`) and any required binary loader extension (e.g. `XEXLoaderWV` for Xbox 360 `.xex`).

## Usage

### 0. (Optional, Xbox 360) Install `GhidraXenon`
Download `GhidraXenon-ghidra-<version>.zip` from [GitHub Releases](https://github.com/Kerilk/pdb-ghidra/releases) and install it via **File -> Install Extensions...** in the Ghidra GUI (or unzip it into `$GHIDRA_HOME/Ghidra/Extensions/` for headless use).

### 1. Build a `.gzf` archive in one command
```bash
scripts/pdb_to_gzf.sh path/to/default.xex path/to/game.pdb path/to/default.xex.gzf --xenon
```
Optional flags: `--xenon`, `--analyze`, `--no-lines`, `--no-inlines`, `--no-flatten`, `--group-by-file`, `--no-group-by-file`, `--ir-out PATH`. Set `GHIDRA_HOME` (default `~/tools/ghidra`), `GHIDRA_MAXMEM` (default `8G`), and `JAVA_HOME` (JDK 25, default `~/tools/jdk-25` if present) as needed.

To keep the persistent Ghidra project directory (`.gpr`/`.rep`) as well, use `scripts/build_ghidra_project.sh`:
```bash
scripts/build_ghidra_project.sh path/to/default.xex path/to/game.pdb ./projects my_proj --xenon --gzf-out path/to/default.xex.gzf
```

### 2. Manual / Ghidra GUI workflow
Export the PDB IR JSON and import it manually in Ghidra:
```bash
exporter/bin/pdb-export-ghidra path/to/game.pdb -o game.pdb-ir.json
```
Then add `ghidra/` to Script Manager's script directories (`Script Directories`), open your loaded program (run `SwitchToXenon.java` first for Xbox 360), run `ImportPdbIr.java`, and select `game.pdb-ir.json` (or run `ExportGzf.java` / **File -> Export Program...** to save a `.gzf`).

## Building `GhidraXenon` from Source

Prebuilt `GhidraXenon-ghidra-<version>.zip` archives are attached to [GitHub Releases](https://github.com/Kerilk/pdb-ghidra/releases), so most users do not need to build the extension. Contributors or users targeting a different Ghidra version can compile it locally against `$GHIDRA_HOME` (requiring `python3`):
```bash
scripts/build_xenon_extension.sh --zip ./GhidraXenon.zip
```
This derives `ppc_64_xenon.pspec`, compiles `ppc_64_xenon_be.sla` against your installed Ghidra `PowerPC` `.sinc` definitions, installs `GhidraXenon` into `$GHIDRA_HOME/Ghidra/Extensions/GhidraXenon`, and writes an installable `GhidraXenon.zip`.

## Notes / Future Work

- **Compiland provenance (`S_OBJNAME` / `S_COMPILE2` / `S_COMPILE3`)**: Not yet surfaced in Ghidra (e.g., grouping or tagging functions by `.obj` / `.lib` origin such as game code vs. CRT/SDK libraries); tracked for a future design decision.

## License & Attribution

- `pdb-ghidra` (including all original Xbox 360 Xenon / VMX128 definitions) is licensed under the BSD 3-Clause License (`LICENSE`).
- The packaged `GhidraXenon` extension builds against and redistributes derived/modified files from Ghidra's PowerPC processor module (National Security Agency, Apache License 2.0); `LICENSE-APACHE-2.0.txt` and `NOTICE` are bundled in the extension archive.
