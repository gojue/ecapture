#!/usr/bin/env bash

set -euo pipefail

# shellcheck source=builder/loong64-toolchain.sh
source "$(dirname "$0")/loong64-toolchain.sh"

kernel_source="${1:-}"
jobs="${JOBS:-$(nproc)}"

if [[ -z "$kernel_source" || ! -f "$kernel_source/Makefile" ]]; then
    echo "usage: $0 /path/to/linux-source" >&2
    exit 2
fi
"$(dirname "$0")/check-build-environment.sh" loong64 linux
for tool in make pahole; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "missing LoongArch kernel build tool: $tool" >&2
        exit 1
    }
done

kernel_version="$(make -s -C "$kernel_source" kernelversion)"
if [[ "$(printf '%s\n%s\n' 6.6 "$kernel_version" | sort -V | head -n 1)" != "6.6" ]]; then
    echo "LoongArch kernel source must be 6.6 or newer; found $kernel_version" >&2
    exit 1
fi

make -C "$kernel_source" ARCH=loongarch LLVM="-$llvm_major" defconfig
# Ubuntu's 6.8 source enables a Loongson DRM driver that calls a helper absent
# from the same source package. Display support is not needed for BTF headers.
"$kernel_source/scripts/config" --file "$kernel_source/.config" \
    --enable DEBUG_INFO \
    --enable DEBUG_INFO_DWARF5 \
    --enable DEBUG_INFO_BTF \
    --disable DEBUG_INFO_NONE \
    --disable DEBUG_INFO_REDUCED \
    --disable DRM_LOONGSON
make -C "$kernel_source" ARCH=loongarch LLVM="-$llvm_major" olddefconfig

# Ubuntu 6.8.0-163 passes a const folio to a non-const folio_size().
# Keep the warning for this BTF input. Kbuild keys CFLAGS by basename,
# so check the full target to exclude other memory.o files.
vmlinux_args=()
if [[ "$(uname -m)" == x86_64 && "$kernel_version" == 6.8.* ]] &&
    grep -Fq 'folio_size(struct folio *folio)' "$kernel_source/include/linux/mm.h" &&
    grep -Fq 'min(upper - addr, folio_size(folio) - offset)' "$kernel_source/mm/memory.c"; then
    # shellcheck disable=SC2016
    vmlinux_args+=('CFLAGS_memory.o=$(if $(filter mm/memory.o,$@),-Wno-error=incompatible-pointer-types-discards-qualifiers)')
fi
make -C "$kernel_source" ARCH=loongarch LLVM="-$llvm_major" -j"$jobs" "${vmlinux_args[@]}" vmlinux
