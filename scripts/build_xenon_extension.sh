#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: build_xenon_extension.sh [options]

Compiles the GhidraXenon (PowerPC:BE:64:Xenon-32addr) SLEIGH module against the
installed Ghidra PowerPC .sinc definitions, installs it into Ghidra's Extensions
directory, and optionally writes a GhidraXenon.zip bundle for GUI installation.

Options:
  --zip PATH     Write an installable GhidraXenon.zip archive to PATH
  --no-install   Compile and optionally zip without copying into $GHIDRA_HOME/Ghidra/Extensions
  -h, --help     Show this help

Environment:
  GHIDRA_HOME    Ghidra installation directory (default: ~/tools/ghidra)
  JAVA_HOME      JDK 25 directory (default: ~/tools/jdk-25 if present)
EOF
}

ZIP_OUT=""
NO_INSTALL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zip)        ZIP_OUT="$2"; shift 2 ;;
    --no-install) NO_INSTALL=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
EXT_SRC="$REPO_ROOT/ghidra-xenon"

GHIDRA_HOME="${GHIDRA_HOME:-$HOME/tools/ghidra}"
if [[ -z "${JAVA_HOME:-}" && -d "$HOME/tools/jdk-25" ]]; then
  export JAVA_HOME="$HOME/tools/jdk-25"
fi
if [[ -n "${JAVA_HOME:-}" ]]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi

SLEIGH_BIN="$GHIDRA_HOME/support/sleigh"
PPC_LANG_DIR="$GHIDRA_HOME/Ghidra/Processors/PowerPC/data/languages"

if [[ ! -x "$SLEIGH_BIN" ]]; then
  echo "sleigh compiler not found at $SLEIGH_BIN (set GHIDRA_HOME)" >&2
  exit 1
fi
if [[ ! -f "$PPC_LANG_DIR/altivec.sinc" ]]; then
  echo "PowerPC languages directory not found at $PPC_LANG_DIR" >&2
  exit 1
fi

BUILD_TMP="$(mktemp -d)"
cleanup() {
  rm -rf "$BUILD_TMP"
}
trap cleanup EXIT

SINC_TMP="$BUILD_TMP/sleigh"
PKG_TMP="$BUILD_TMP/GhidraXenon"
mkdir -p "$SINC_TMP" "$PKG_TMP/data/languages"

cp "$PPC_LANG_DIR"/*.sinc "$SINC_TMP/"
cp "$EXT_SRC/data/languages/ppc_64_xenon_be.slaspec" "$SINC_TMP/"
cp "$EXT_SRC/data/languages/vmx128.sinc" "$SINC_TMP/"

# Keep AltiVec 1.0 (before Power ISA 2.07+ additions that reuse VMX128 OP=4 encodings)
# and inject VX128 bitfield definitions into instr(32) inside ppc_common.sinc.
python3 - "$PPC_LANG_DIR/altivec.sinc" "$SINC_TMP/altivec_xenon.sinc" \
           "$PPC_LANG_DIR/ppc_common.sinc" "$SINC_TMP/ppc_common.sinc" \
           "$EXT_SRC/data/languages/vmx128_tokens.sinc" <<'PY'
import sys
alt_src, alt_dst, com_src, com_dst, tok_src = sys.argv[1:6]
lines = open(alt_src, "r", encoding="utf-8").readlines()
cut = next((i for i, ln in enumerate(lines) if "# 2.07 additions" in ln), None)
if cut is None:
    raise RuntimeError("Could not find '# 2.07 additions' marker in altivec.sinc")

replaced_altivec = {
    "vaddfp", "vsubfp", "vmaddfp", "vnmsubfp", "vmaxfp", "vminfp",
    "vrefp", "vrsqrtefp", "vrfim", "vrfin", "vrfip", "vrfiz",
    "vcfux", "vcfsx", "vctuxs", "vctsxs",
    "vcmpeqfp", "vcmpeqfp.", "vcmpgefp", "vcmpgefp.", "vcmpgtfp", "vcmpgtfp.",
    "vcmpequw", "vcmpequw.",
    "vand", "vandc", "vnor", "vor", "vxor", "vsel",
    "vspltw", "vspltisw", "vmrghw", "vmrglw", "vslw", "vsrw", "vsraw", "vrlw",
}
stripped = set()
alt_out = []
i = 0
while i < cut:
    ln = lines[i]
    if ln.startswith(":"):
        mnem = ln[1:].split()[0]
        if mnem in replaced_altivec:
            stripped.add(mnem)
            depth = 0
            saw_open = False
            while i < cut:
                depth += lines[i].count("{") - lines[i].count("}")
                if "{" in lines[i]:
                    saw_open = True
                i += 1
                if saw_open and depth <= 0:
                    break
            continue
    alt_out.append(ln)
    i += 1
if stripped != replaced_altivec:
    missing = sorted(replaced_altivec - stripped)
    raise RuntimeError(f"Expected 38 AltiVec constructors to strip, missing: {missing}")
with open(alt_dst, "w", encoding="utf-8", newline="\n") as f:
    f.writelines(alt_out)

com_lines = open(com_src, "r", encoding="utf-8").readlines()
tok_text = open(tok_src, "r", encoding="utf-8").read()
in_instr = False
inserted = False
out_lines = []
for ln in com_lines:
    if ln.strip().startswith("define token instr(32)"):
        in_instr = True
    elif in_instr and not inserted and ln.strip().startswith(";"):
        out_lines.append("\n\t# VMX128 fields\n")
        out_lines.append(tok_text)
        if not tok_text.endswith("\n"):
            out_lines.append("\n")
        inserted = True
        in_instr = False
    out_lines.append(ln)
if not inserted:
    raise RuntimeError("Could not find closing ';' of define token instr(32) in ppc_common.sinc")
with open(com_dst, "w", encoding="utf-8", newline="\n") as f:
    f.writelines(out_lines)
PY

cp "$SINC_TMP"/*.sinc "$PKG_TMP/data/languages/"
cp "$SINC_TMP/ppc_64_xenon_be.slaspec" "$PKG_TMP/data/languages/"

echo "Checking VMX128/AltiVec patterns with sleigh -l..."
STRICT_LOG="$BUILD_TMP/sleigh_strict.log"
"$SLEIGH_BIN" -l "$PKG_TMP/data/languages/ppc_64_xenon_be.slaspec" "$BUILD_TMP/strict_check.sla" >"$STRICT_LOG" 2>&1 || true
if grep -qiE "(vmx128|altivec_xenon)" "$STRICT_LOG"; then
  cat "$STRICT_LOG"
  echo "SLEIGH reported errors or pattern conflicts in VMX128/AltiVec specs." >&2
  exit 1
fi
rm -f "$BUILD_TMP/strict_check.sla"

echo "Compiling Xenon SLEIGH specification..."
SLEIGH_LOG="$BUILD_TMP/sleigh.log"
if ! "$SLEIGH_BIN" "$PKG_TMP/data/languages/ppc_64_xenon_be.slaspec" "$PKG_TMP/data/languages/ppc_64_xenon_be.sla" >"$SLEIGH_LOG" 2>&1; then
  cat "$SLEIGH_LOG"
  echo "SLEIGH compilation failed." >&2
  exit 1
fi
cat "$SLEIGH_LOG"
if grep -qiE "\bERROR\b" "$SLEIGH_LOG"; then
  echo "SLEIGH reported errors." >&2
  exit 1
fi
if [[ ! -s "$PKG_TMP/data/languages/ppc_64_xenon_be.sla" ]]; then
  echo "Compiled .sla file missing or empty." >&2
  exit 1
fi

cp "$EXT_SRC/extension.properties" "$PKG_TMP/"
cp "$EXT_SRC/Module.manifest" "$PKG_TMP/"
cp "$EXT_SRC/data/languages/ppc_xenon.ldefs" "$PKG_TMP/data/languages/"
cp "$EXT_SRC/data/languages/ppc_64_xenon.pspec" "$PKG_TMP/data/languages/"
cp "$EXT_SRC/data/languages/ppc_64_32_xenon.cspec" "$PKG_TMP/data/languages/"

if [[ "$NO_INSTALL" -eq 0 ]]; then
  DEST_EXT="$GHIDRA_HOME/Ghidra/Extensions/GhidraXenon"
  rm -rf "$DEST_EXT"
  cp -a "$PKG_TMP" "$DEST_EXT"
  echo "Installed GhidraXenon to $DEST_EXT"
fi

if [[ -n "$ZIP_OUT" ]]; then
  ZIP_ABS="$ZIP_OUT"
  if [[ "$ZIP_ABS" != /* ]]; then
    ZIP_ABS="$(pwd)/$ZIP_ABS"
  fi
  mkdir -p "$(dirname "$ZIP_ABS")"
  rm -f "$ZIP_ABS"
  python3 - "$BUILD_TMP" "$ZIP_ABS" <<'PY'
import os, sys, time, zipfile
root_dir, out_zip = sys.argv[1], sys.argv[2]
pkg_dir = os.path.join(root_dir, "GhidraXenon")
now = time.localtime(time.time())[:6]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for cur, dirs, files in os.walk(pkg_dir):
        dirs.sort()
        rel_dir = os.path.relpath(cur, root_dir).replace("\\", "/").rstrip("/") + "/"
        zi = zipfile.ZipInfo(rel_dir, now)
        zi.external_attr = (0o40755 << 16) | 0x10
        zf.writestr(zi, b"")
        for fn in sorted(files):
            full = os.path.join(cur, fn)
            rel = os.path.relpath(full, root_dir).replace("\\", "/")
            zf.write(full, rel)
PY
  echo "Packaged extension zip at $ZIP_ABS"
fi
