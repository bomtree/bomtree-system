# Bomtree Linux Stage 0 -> Stage 3 Self-Hosting Bootstrap Specification
# Strictly from-scratch builds: Stage 0 (host seed) -> Stage 1 (initial native)
# -> Stage 2 (self-hosted) -> Stage 3 (bit-identical verification: stage2 == stage3).

bootstrap_arch(
    name = "x86_64",
    target_triple = "x86_64-bomtree-linux-gnu",
    stage0 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
    stage1 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#pkg-config",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
    stage2 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#pkg-config",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
    stage3 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#pkg-config",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
)

bootstrap_arch(
    name = "aarch64",
    target_triple = "aarch64-bomtree-linux-gnu",
    stage0 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
    stage1 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#pkg-config",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
    stage2 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#pkg-config",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
    stage3 = [
        "bomtree#binutils",
        "bomtree#gcc",
        "bomtree#glibc",
        "bomtree#make",
        "bomtree#pkg-config",
        "bomtree#bash",
        "bomtree#coreutils",
    ],
)
