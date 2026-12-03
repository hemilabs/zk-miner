# What the macOS beta kit's GPU code was validated with (B9-PKG, B9-M26: R17 IR scan, run_stress.sh,
# the risc0 Metal unit suites, the stock 3.1.0 verifier matrix at default/8/4 GiB, the A/B and full
# benchmarks). Sourced by assemble-macos.sh and check-macos-release.sh, which refuse a kit outside it
# unless the opt-in named below is set. Change these only with a new validation (and its note).
#
# The Metal compiler: Metal Toolchain 27B47 (Xcode 27.2). Every metallib carries the first line of
# its compiler's `metal --version` in its AIR, so the kit's check reads it from the worker itself.
# Opt-in for another compiler: METAL_COMPILER_UNVALIDATED=1.
VALIDATED_METAL_COMPILER='Apple metal version 32023.922 (metalfe-32023.922.4)'
# The macOS major versions whose offline (AOT) archive sets were validated (on macOS 27.2.1, M5 Max,
# applegpu_g17s). A macOS 27 runtime opens a macos26 set renamed to its key but takes no pipeline
# from it, so a macos26 set could not be validated here (B9-M26 note). Opt-in for another key:
# AOT_ALLOW_UNVALIDATED_OS=1 (assemble-macos.sh then records it in BUILDINFO aot_os_unvalidated).
VALIDATED_AOT_OS_MAJORS='27'
# The risc0 fix every kit's risc0 must contain (item KS1F): hemilabs/risc0 f402661b0, "Metal NTT:
# threadgroup barriers around the 8-lane transposes (M2 fix)". Without it every multi-pass NTT on an
# Apple M2 GPU (applegpu_g14) comes out wrong at random elements, so every proof fails the NTT
# self-check (the M5 never showed it). A kit built from a branch whose pin lacked it (81ee699e3)
# failed on an M2. assemble-macos.sh refuses a build whose risc0 commit does not have it in its
# history (git merge-base --is-ancestor, in the checkout cargo built from), and records the check in
# BUILDINFO as risc0_m2_ntt_fix=<this sha> ok; check-macos-kit.py refuses a kit without that line.
# No opt-in: a newer fix that supersedes it still has it as an ancestor.
RISC0_M2_NTT_FIX='f402661b09f8abf73ab146da5733f2e5be320fcb'
# risc0 commits known to lack it, refused by check-macos-kit.py as a kit's BUILDINFO risc0_rev
# (also a kit whose line is forged): the pin before M2FIX.
RISC0_KNOWN_BAD_REVS='81ee699e3df4a08e9950f3374571ddeb250e6009'
