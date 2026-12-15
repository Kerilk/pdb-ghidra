#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: pdb_to_gzf.sh <binary_path> <pdb_or_ir_path> <output.gzf> [options]

Imports a binary and its PDB (or exported IR JSON) into a temporary Ghidra project,
applies repaired types/symbols/lines, and packs the result into a standalone .gzf archive.

Options (forwarded to build_ghidra_project.sh):
  --xenon             Switch program language to PowerPC:BE:64:Xenon-32addr before PDB import
  --analyze           Run Ghidra auto-analysis after PDB import (default: -noanalysis)
  --no-lines          Skip C13 source/line map import
  --no-inlines        Skip S_INLINESITE inline call-site annotations
  --no-flatten        Disable flattening of anonymous nested structs inside parent structs
  --group-by-file     Place types in folders named after their defining header/source file
  --no-group-by-file  Disable file-based folders even on modern IPI PDBs
  --ir-out PATH       Keep exported IR JSON at PATH instead of a temporary file
  -h, --help          Show this help

Environment:
  GHIDRA_HOME     Ghidra installation directory (default: ~/tools/ghidra)
  GHIDRA_MAXMEM   Maximum JVM heap size for headless Ghidra (default: 8G)
  JAVA_HOME       JDK 25 directory (default: ~/tools/jdk-25 if present)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ $# -lt 3 ]]; then
  usage >&2
  exit 1
fi

BINARY_PATH="$1"
INPUT_PDB_OR_IR="$2"
GZF_OUT="$3"
shift 3

if [[ "$GZF_OUT" == /* ]]; then
  GZF_ABS="$GZF_OUT"
else
  GZF_ABS="$(pwd)/$GZF_OUT"
fi
mkdir -p "$(dirname "$GZF_ABS")"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_PROJ="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_PROJ"
}
trap cleanup EXIT

"$SCRIPT_DIR/build_ghidra_project.sh" \
  "$BINARY_PATH" \
  "$INPUT_PDB_OR_IR" \
  "$TMP_PROJ" "pdb_export" \
  --gzf-out "$GZF_ABS" \
  "$@"
