# ============================================================================
# YamOS CI build container — compiles the kernel/ISO and runs the verify gates
# including live OVMF UEFI Secure Boot and swtpm TPM 2.0 probes (Phase 7).
# ============================================================================
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential gcc make binutils nasm \
        xorriso mtools dosfstools \
        e2fsprogs \
        qemu-system-x86 qemu-utils \
        qemu-system-arm qemu-system-misc \
        gcc-aarch64-linux-gnu gcc-riscv64-linux-gnu \
        ovmf swtpm tpm2-tools \
        openssl python3 python3-cryptography python3-pip python3-yaml \
        git curl xxd ca-certificates sudo \
    && rm -rf /var/lib/apt/lists/*

# virt-firmware provides virt-fw-vars (OVMF varstore PK/KEK/db enrollment).
# Fall back to PyPI when the distro package is unavailable.
RUN (apt-get update \
        && apt-get install -y --no-install-recommends virt-firmware \
        && rm -rf /var/lib/apt/lists/*) \
    || pip3 install --break-system-packages --no-cache-dir virt-firmware

WORKDIR /workspace
COPY . .

# Bootloader (Limine), pinned FatFs, and mbedTLS 3.6.2 static libraries.
RUN make setup
RUN git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
        --branch v3.6.2 --depth 1 --recurse-submodules \
    && git -C third_party/mbedtls apply /workspace/patches/mbedtls-3.6.2-yamos.patch \
    && make -C third_party/mbedtls/library -j"$(nproc)"

CMD ["bash"]
