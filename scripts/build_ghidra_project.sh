#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: build_ghidra_project.sh <binary_path> <pdb_or_ir_path> <project_dir> <project_name> [options]

Creates a Ghidra project from a binary (e.g. XEX/PE) and injects repaired PDB information
via ImportPdbIr.java.

Options:
  --analyze           Run Ghidra auto-analysis after PDB import (default: -noanalysis)
  --xenon             Switch program language to PowerPC:BE:64:Xenon-32addr before PDB import
  --no-lines          Skip C13 source/line map import
  --no-inlines        Skip S_INLINESITE inline call-site annotations
  --no-flatten        Disable flattening of anonymous nested structs inside parent structs
  --group-by-file     Place types in folders named after their defining header/source file (including extension)
  --no-group-by-file  Disable file-based folders even on modern IPI PDBs
  --ir-out PATH       Keep exported IR JSON at PATH instead of a temporary file
  --gzf-out PATH      Export the imported program as a Ghidra Zip File (.gzf) at PATH
  -h, --help          Show this help

Environment:
  GHIDRA_HOME     Ghidra installation directory (default: ~/tools/ghidra)
  GHIDRA_MAXMEM   Maximum JVM heap size for headless Ghidra (default: 8G)
  JAVA_HOME       JDK 25 directory (default: ~/tools/jdk-25 if present)
EOF
}

if [[ $# -lt 4 ]]; then
  usage >&2
  exit 1
fi

BINARY_PATH="$1"
INPUT_PDB_OR_IR="$2"
PROJECT_DIR="$3"
PROJECT_NAME="$4"
shift 4

ANALYZE=0
XENON=0
NO_LINES=0
NO_INLINES=0
NO_FLATTEN=0
GROUP_BY_FILE=""
IR_OUT=""
GZF_OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --analyze)          ANALYZE=1; shift ;;
    --xenon)            XENON=1; shift ;;
    --no-lines)         NO_LINES=1; shift ;;
    --no-inlines)       NO_INLINES=1; shift ;;
    --no-flatten)       NO_FLATTEN=1; shift ;;
    --group-by-file)    GROUP_BY_FILE="--group-by-file"; shift ;;
    --no-group-by-file) GROUP_BY_FILE="--no-group-by-file"; shift ;;
    --ir-out)           IR_OUT="$2"; shift 2 ;;
    --gzf-out)          GZF_OUT="$2"; shift 2 ;;
    -h|--help)          usage; exit 0 ;;
    *)                  echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

GHIDRA_HOME="${GHIDRA_HOME:-$HOME/tools/ghidra}"
if [[ -z "${JAVA_HOME:-}" && -d "$HOME/tools/jdk-25" ]]; then
  export JAVA_HOME="$HOME/tools/jdk-25"
fi
if [[ -n "${JAVA_HOME:-}" ]]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi

export GHIDRA_MAXMEM="${GHIDRA_MAXMEM:-8G}"
export GHIDRA_HEADLESS_MAXMEM="${GHIDRA_HEADLESS_MAXMEM:-$GHIDRA_MAXMEM}"

ANALYZE_HEADLESS="$GHIDRA_HOME/support/analyzeHeadless"
if [[ ! -x "$ANALYZE_HEADLESS" ]]; then
  echo "analyzeHeadless not found at $ANALYZE_HEADLESS (set GHIDRA_HOME)" >&2
  exit 1
fi

TMP_IR=""
cleanup() {
  if [[ -n "$TMP_IR" && -f "$TMP_IR" ]]; then
    rm -f "$TMP_IR"
  fi
}
trap cleanup EXIT

if [[ "$INPUT_PDB_OR_IR" == *.json ]]; then
  IR_PATH="$INPUT_PDB_OR_IR"
else
  if [[ -n "$IR_OUT" ]]; then
    IR_PATH="$IR_OUT"
  else
    TMP_IR="$(mktemp --suffix=.pdb-ir.json)"
    IR_PATH="$TMP_IR"
  fi
  EXPORT_ARGS=("$INPUT_PDB_OR_IR" -o "$IR_PATH")
  [[ "$NO_LINES" -eq 1 ]] && EXPORT_ARGS+=(--no-lines)
  [[ "$NO_INLINES" -eq 1 ]] && EXPORT_ARGS+=(--no-inlines)
  ruby "$REPO_ROOT/exporter/bin/pdb-export-ghidra" "${EXPORT_ARGS[@]}"
fi

mkdir -p "$PROJECT_DIR"
POST_ARGS=("ImportPdbIr.java" "$IR_PATH")
[[ "$NO_LINES" -eq 1 ]] && POST_ARGS+=(--no-lines)
[[ "$NO_INLINES" -eq 1 ]] && POST_ARGS+=(--no-inlines)
[[ "$NO_FLATTEN" -eq 1 ]] && POST_ARGS+=(--no-flatten-anon)
[[ -n "$GROUP_BY_FILE" ]] && POST_ARGS+=("$GROUP_BY_FILE")

HEADLESS_ARGS=(
  "$PROJECT_DIR" "$PROJECT_NAME"
  -import "$BINARY_PATH"
  -scriptPath "$REPO_ROOT/ghidra"
)
if [[ "$XENON" -eq 1 ]]; then
  HEADLESS_ARGS+=(-preScript SwitchToXenon.java)
fi
HEADLESS_ARGS+=(-postScript "${POST_ARGS[@]}")
if [[ "$ANALYZE" -eq 0 ]]; then
  HEADLESS_ARGS+=(-noanalysis)
fi

"$ANALYZE_HEADLESS" "${HEADLESS_ARGS[@]}"

if [[ -n "$GZF_OUT" ]]; then
  if [[ "$GZF_OUT" == /* ]]; then
    GZF_ABS="$GZF_OUT"
  else
    GZF_ABS="$(pwd)/$GZF_OUT"
  fi
  PROG_NAME="$(basename "$BINARY_PATH")"
  "$ANALYZE_HEADLESS" "$PROJECT_DIR" "$PROJECT_NAME" \
    -process "$PROG_NAME" \
    -noanalysis \
    -scriptPath "$REPO_ROOT/ghidra" \
    -postScript ExportGzf.java "$GZF_ABS"
fi
