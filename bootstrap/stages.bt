# Bomtree Linux Stage 0 -> Stage 3 Self-Hosting Bootstrap Specification
# Strictly from-scratch builds: Stage 0 (host seed) -> Stage 1 (initial native)
# -> Stage 2 (self-hosted) -> Stage 3 (bit-identical verification: stage2 == stage3).

_FULL_NATIVE = [
    "bomtree#linux-headers",
    "bomtree#glibc",
    "bomtree#gcc",
    "bomtree#binutils",
    "bomtree#zlib",
    "bomtree#make",
    "bomtree#busybox",
    "bomtree#bash",
    "bomtree#coreutils",
    "bomtree#m4",
    "bomtree#bison",
    "bomtree#gawk",
    "bomtree#perl",
    "bomtree#openssl",
    "bomtree#python",
    "bomtree#pkg-config",
    "bomtree#pcre2",
]

bootstrap_arch(
    name = "x86_64",
    target_triple = "x86_64-bomtree-linux-gnu",
    stage0 = _FULL_NATIVE,
    stage1 = _FULL_NATIVE,
    stage2 = _FULL_NATIVE,
    stage3 = _FULL_NATIVE,
)

bootstrap_arch(
    name = "aarch64",
    target_triple = "aarch64-bomtree-linux-gnu",
    stage0 = _FULL_NATIVE,
    stage1 = _FULL_NATIVE,
    stage2 = _FULL_NATIVE,
    stage3 = _FULL_NATIVE,
)
