#!/usr/bin/env bash
# Apply Pakunoda's out-of-tree Volatility 3 fixes to a Vol3 checkout.
#
# Currently one patch: patches/vol3-kernel_symbol-prel32.patch, which repairs
# `kernel_symbol` PREL32 offset resolution (a TypeError on every PREL32 kernel,
# a 4/8-byte anchor error in the offsets themselves) and the kallsyms binary
# search that crashed on an unreadable symbol name. Verified against v2.27.1
# and v2.28.2; see the patch header for the full diagnosis.
#
# The Vol3 checkouts are reference copies. Run this only against a checkout you
# intend to modify, and re-run it after pulling upstream.
#
# Usage: ./scripts/apply_vol3_patches.sh [--dry-run] <volatility3-checkout>

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly PATCH_DIR="${SCRIPT_DIR}/../patches"
readonly PATCHES=("vol3-kernel_symbol-prel32.patch")

# Sentinels proving the fix is live in the tree, checked after every apply.
readonly EXTENSIONS_REL="volatility3/framework/symbols/linux/extensions/__init__.py"
readonly KALLSYMS_REL="volatility3/framework/symbols/linux/kallsyms.py"

usage() {
    cat <<'EOF'
Usage: ./scripts/apply_vol3_patches.sh [--dry-run] <volatility3-checkout>

Arguments:
  <volatility3-checkout>  Path to the root of a Volatility 3 checkout
                          (the directory containing vol.py and volatility3/).

Options:
  --dry-run   Run every check, including `git apply --check`, but do not
              modify the checkout.
  -h, --help  Show this message.
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

# A Vol3 checkout is identified by the files the patches actually touch,
# not by a directory name, so a rename or a fork still validates.
assert_is_vol3_checkout() {
    local checkout="$1"
    [[ -d "$checkout" ]] || die "not a directory: ${checkout}"
    for marker in "volatility3/framework/__init__.py" "$EXTENSIONS_REL" "$KALLSYMS_REL"; do
        [[ -f "${checkout}/${marker}" ]] ||
            die "${checkout} does not look like a Volatility 3 checkout (missing ${marker})"
    done
}

report_version() {
    local checkout="$1"
    local version_file="${checkout}/volatility3/framework/constants/_version.py"
    local version
    version="$(awk '/^VERSION_(MAJOR|MINOR|PATCH) = [0-9]+/ { printf "%s%s", sep, $3; sep = "." }' \
        "$version_file" 2>/dev/null || true)"
    echo "Volatility 3 checkout: ${checkout}${version:+ (version ${version})}"
}

# git apply exits non-zero both for "will not apply" and for "already applied",
# so probe the reverse direction to tell those two apart.
is_already_applied() {
    local checkout="$1" patch="$2"
    (cd "$checkout" && git apply --reverse --check "$patch" >/dev/null 2>&1)
}

assert_applies_cleanly() {
    local checkout="$1" patch="$2"
    (cd "$checkout" && git apply --check "$patch") ||
        die "patch does not apply cleanly to ${checkout}: $(basename "$patch")"
}

assert_absent() {
    local file="$1" pattern="$2" what="$3"
    ! grep -qE "$pattern" "$file" || die "post-apply check failed: ${what}"
}

assert_present() {
    local file="$1" pattern="$2" what="$3"
    grep -qE "$pattern" "$file" || die "post-apply check failed: ${what}"
}

# Assert the patched semantics rather than the patch's own diff: _offset_to_ptr
# must take a member name, the PREL32 branches must use address_to_string, and
# the kallsyms bisection must handle an unreadable name.
verify_patched_tree() {
    local checkout="$1"
    local extensions="${checkout}/${EXTENSIONS_REL}"
    local kallsyms="${checkout}/${KALLSYMS_REL}"

    assert_present "$extensions" \
        '_offset_to_ptr\(self, member_name: str\) -> int:' \
        "_offset_to_ptr does not take a member name"
    assert_present "$extensions" \
        '_offset_to_ptr\("value_offset"\)' \
        "value_offset call site not converted to a member name"
    assert_absent "$extensions" \
        '_offset_to_ptr\(self\.(value|name|namespace)_offset\)' \
        "a call site still passes an already-read offset value"
    assert_absent "$extensions" \
        '^ *(name_offset|namespace_offset) = self\._offset_to_ptr' \
        "a *_offset branch still routes through the shared pointer_to_string tail"
    assert_present "$extensions" \
        'address=self\._offset_to_ptr\("name_offset"\)' \
        "the name_offset branch does not use address_to_string"
    assert_present "$extensions" \
        'address=self\._offset_to_ptr\("namespace_offset"\)' \
        "the namespace_offset branch does not use address_to_string"
    # The char* branches must keep pointer_to_string; only the *_offset ones changed.
    assert_present "$extensions" \
        'utility\.pointer_to_string\($' \
        "the pre-4.19 char* branches lost pointer_to_string"
    assert_present "$kallsyms" \
        'if result is None:' \
        "the kallsyms binary search still cannot handle an unreadable name"

    python3 -m py_compile "$extensions" "$kallsyms" ||
        die "patched files do not compile"
    # py_compile writes bytecode next to the sources; leave the tree as found.
    rm -rf "$(dirname "$extensions")/__pycache__" "$(dirname "$kallsyms")/__pycache__"

    echo "  verified: PREL32 resolution anchored on the member, kallsyms search None-safe"
}

apply_patch() {
    local checkout="$1" patch="$2" dry_run="$3"
    local name
    name="$(basename "$patch")"

    [[ -f "$patch" ]] || die "patch not found: ${patch}"

    if is_already_applied "$checkout" "$patch"; then
        echo "  ${name}: already applied, skipping"
        return 0
    fi

    assert_applies_cleanly "$checkout" "$patch"

    if [[ "$dry_run" == "true" ]]; then
        echo "  ${name}: applies cleanly (dry run, not applied)"
        return 0
    fi

    (cd "$checkout" && git apply "$patch") || die "failed to apply ${name}"
    echo "  ${name}: applied"
}

main() {
    local dry_run="false"
    local checkout=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) dry_run="true"; shift ;;
            -h|--help) usage; exit 0 ;;
            -*) usage >&2; die "unknown option: $1" ;;
            *)
                [[ -z "$checkout" ]] || { usage >&2; die "unexpected extra argument: $1"; }
                checkout="$1"; shift ;;
        esac
    done

    [[ -n "$checkout" ]] || { usage >&2; exit 1; }
    local resolved
    resolved="$(cd "$checkout" 2>/dev/null && pwd)" ||
        die "no such directory: ${checkout}"
    checkout="$resolved"

    assert_is_vol3_checkout "$checkout"
    report_version "$checkout"
    if [[ "$dry_run" == "true" ]]; then
        echo "Dry run: no files will be modified."
    fi

    for patch_name in "${PATCHES[@]}"; do
        apply_patch "$checkout" "${PATCH_DIR}/${patch_name}" "$dry_run"
    done

    if [[ "$dry_run" == "false" ]]; then
        verify_patched_tree "$checkout"
        echo "Done."
    fi
}

main "$@"
