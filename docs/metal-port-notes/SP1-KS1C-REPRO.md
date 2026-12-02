# SP1-KS1C check 3: why the SP1 server binary differs between kit builds

**Question.** KIT-M5MAX and KIT-FINAL were both built from the SP1 fork `zkminer/metal` `78880d565` with Rust
1.97.1, by the same tools, but their `sp1-gpu-server` (`provers/sp1-gpu-server-metal`) binaries differ.
Why? No GPU work was done for this check. The fork, the repo and the kit tools were not changed.

**Answer.** Every difference comes from the **Go part** of the server, which is gnark-ffi's
`libsp1gnark.a`. gnark-ffi's `build.rs` runs `go build -buildmode=c-archive`. The Rust code, the embedded
metallib and the code signature are not a cause. There are two causes:

1. **The Go toolchain path (GOROOT) differs between the builds.** `env.sh` puts
   `$HOME/zkminer/deps/go-toolchain/go/bin` on `PATH`, and kit builds run with a scratch `HOME` (a
   `buildhome` with a `zkminer` symlink). Go takes GOROOT from the path of its own executable, so GOROOT
   was `…/KS1B/verify/buildhome/zkminer/deps/go-toolchain/go` for KIT-M5MAX and
   `…/KS1C/kitfinal/buildhome/zkminer/deps/go-toolchain/go` for KIT-FINAL. The build does not use
   `-trimpath`, so this path is stored:
   - in about 760 file names in `__gopclntab`;
   - in `runtime.defaultGOROOT`.

   GOROOT is also an input to the Go build ID.
2. **The Go build ID depends on the time of the build, even at the same path.** The last part of the Go
   build ID is a hash of the linked output. For a c-archive, that output includes the `ar`/ranlib
   timestamp of `__.SYMDEF`. So every `go build` gives a different 20-byte build ID string in `go.o`. That
   string is linked into the server at `go:buildid`.

The build directory (`CARGO_TARGET_DIR`, `zk-miner-wt-sp1-KITM5` vs `…-KITF`) is **not** a cause for the
server. No target-directory or worktree path appears anywhere in either server binary.

## What differs, measured

Both kits were unpacked into `KS1C/repro/{m5max,final}`. The extracted copies were deleted afterwards.

| File | KIT-M5MAX | KIT-FINAL | Same? |
|---|---|---|---|
| `provers/sp1-gpu-server-metal` | `b026fd9c37a6…8d9f24` | `9ad962d38e25…20789d` | no (size **equal**: 88,775,920 B) |
| `provers/zkminer-prove-sp1` | `1e623c0e73d7…07d7db` | `c47db7edb2ef…9c6ed9` | no (expected: different zk-miner commit) |
| `provers/zkminer-prove-risc0-metal` | `2956aeeecd53…b1aa4a` | `e5ab094d7d2e…1dd2` | no (expected: different commit) |
| `zkminer` | `592193c9d0e6…c45e94` | `787d576dfb5b…e34eb` | no (expected: different commit) |
| `BUILDINFO` | | | differs only in `commit=` (bd6e139e vs c68d1d48) |
| `tools/macos-smoke.sh` | | | differs (changed in KS1C) |
| `LICENSE`, `README.md`, `install.sh`, other `tools/*` | | | same |

The three zk-miner binaries come from different zk-miner commits (`bd6e139e` → `c68d1d48`). That range
changes `crates/zkminer-prove-sp1` and `crates/zkminer-prover-protocol`, so these two kits cannot show
whether those binaries are reproducible. See "zk-miner binaries" below.

### The server, section by section

A Mach-O section compare of the two servers (a script that reads the load commands and compares each
section's bytes):

| Section | Result | Why |
|---|---|---|
| `__TEXT,__text` (36.5 MB) | **40 bytes** differ, all at `0x101a09040–92` | the `go:buildid` symbol at `runtime.text`, which holds the Go build ID string |
| `__TEXT,__rodata` (Go) | 48 bytes differ | `runtime.defaultGOROOT.str`, the GOROOT path |
| `__TEXT,__gopclntab` | 7,358,626 → 7,360,146 B (+1,520) | Go file-name table. `KS1B/verify` → `KS1C/kitfinal` is 2 characters longer, times about 760 GOROOT files = 1,520 B |
| `__TEXT,__eh_frame` | 124,387 bytes differ, same size | it is placed after `__gopclntab` and moved by +0x5f0, so its PC-relative offsets change |
| `__DATA,__data` | 1 byte | `runtime.defaultGOROOT`'s string length |
| `__DATA,__go_module` | 16 bytes | `runtime.firstmoduledata`'s offsets into the moved pclntab |
| `__LINKEDIT` | about 72,000 bytes | the 3 moved Go symbols (`go:func.*`, `runtime.findfunctab`, `runtime.epclntab`), and the code signature's page hashes for the changed pages |
| everything else | **identical** | includes `__TEXT,__const` (14.1 MB, which holds the metallib), `__cstring`, `__gcc_except_tab`, `__unwind_info`, all of `__DATA_CONST`, `__go_buildinfo` and `__noptrdata` |

- **Load commands** (`otool -l`): the only differences are the `__gopclntab` size, the addresses and
  offsets of the two sections after it, and `LC_UUID` (`7F25F32A…` vs `A9D4623E…`), which the linker
  derives from the content. Build version, minimum OS, dylibs and rpaths are the same.
- **Symbols** (`nm -n`): 111,176 in both. Exactly 3 differ, the moved Go symbols listed above.
- **Strings** (`strings -a -n 6`): about 1,560 lines differ. After replacing the two `buildhome` prefixes
  with one placeholder, the only line left is the Go build ID:
  - `V_I2mXvj…/8_NY1FPB…/7yNXtwTg…/he9nI6et…` (KIT-M5MAX);
  - `rH2RRxSE…/8_NY1FPB…/7yNXtwTg…/Wv_dZXAL…` (KIT-FINAL).

  The first part (the action ID, which hashes GOROOT) and the last part (the content ID) differ. The two
  middle parts are equal.
- **Embedded metallib.** There is one real `MTLB` blob, at file offset 38,952,698, 5,824,670 B, sha256
  `f5b7e9fceb9a3981a75add49c781aa98d94df653ba444a022f7c7cac21a53254`. It is **identical** in both. The
  Metal compile is deterministic, so the metallib is not a cause.
- **Code signature.** Both servers are ad hoc and linker-signed (`flags=0x20002(adhoc,linker-signed)`)
  with the same identifier, `sp1_gpu_server-d0ec373901f782d2`. The identifier comes from the same
  `-C metadata`, so the Rust crate graph and flags hashed the same. The ad hoc signature holds no time
  or identity; its CDHash only follows the content. After `codesign --remove-signature` on copies, the
  two are still 88,087,576 B each and still differ (7,143,819 bytes, nearly all in the moved
  `__gopclntab`). **The signature is a consequence, not a cause.**
- **Absolute paths in the server.** These are the same in both builds:
  - `/Users/user/.cargo/registry/src` (1,011 strings);
  - `/Users/user/.rustup/toolchains/1.97.1-…` (240);
  - `/Users/user/zkminer/deps/sp1-metal` (23);
  - `/Users/user/zkminer/deps/go-toolchain/gopath/pkg/mod/…` (`GOPATH` is set to an absolute path,
    and it is also in gnark-crypto's assembler file names).

  The only path that differs is the GOROOT path that `HOME` gives (764 strings).

## Proof of the two causes (Go archive only, no server rebuild)

The gnark-ffi Go package was copied out of the fork, which was not touched. It was built with the same
command as `build.rs` (`go build -tags=debug -buildmode=c-archive`, `CGO_ENABLED=1`, CGO flags with
`-mmacosx-version-min=26.0`). The build used:
- Go 1.26.11 from `deps/go-toolchain`, reached through two symlinked `HOME`-style paths of different
  lengths (`gotest/hA/…` and `gotest/hBBB/…`);
- `GOPROXY=off`, `GOTOOLCHAIN=local`, `-mod=readonly`;
- a separate `GOCACHE` for each build;
- a scratch `HOME`.

Each build took 4–5 s.

| Build | Result |
|---|---|
| no `-trimpath`, path A vs path B | the archives differ in size (50,639,656 vs 50,672,424 B); `go.o` holds the GOROOT path 5,051 times |
| no `-trimpath`, path A twice, minutes apart | `go.o` differs in **20 bytes**: the content-ID part of the Go build ID (`…/EEFJRrCW…` vs `…/D9IsnftU…`). The same is true with `-trimpath` (`…/HnrCxd0U…` vs `…/zAOHFE2h…`) |
| `GOFLAGS=-trimpath`, path A vs path B | same size (50,049,760 B), no GOROOT path. They still differ: the `__.SYMDEF` timestamp, plus 20 bytes of build ID in `go.o` |
| `GOFLAGS=-trimpath` **and** `ZERO_AR_DATE=1`, path A vs path B | **byte-identical** archives: sha256 `d836a18b23c08202fc1ee5d494eb7718270ecaaadf01dd1674f192904c6aba06`, ar members dated 1969 with uid/gid 0 |

`ZERO_AR_DATE=1` is read by Apple's `ar`, `ranlib` and `ld`. Together the two settings remove both causes.
The server link itself was not rebuilt. With identical `libsp1gnark.a` inputs, the server sections listed
above have no other source of difference. This is **inferred from the section compare, not measured** by
two full server rebuilds. Two cold server builds would have needed more disk than the 40 GiB floor allowed
(about 43–49 GiB free during this check).

## Proposed change (not applied)

The smallest change: in `scripts/mac/sp1-build-env.sh`, in the `--go` branch, which only the server build
uses:

```bash
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-trimpath"   # no GOROOT/GOPATH paths in gnark-ffi's archive
export ZERO_AR_DATE=1                             # no ar/ranlib time in the archive or in Go's build ID
```

- The fork does not change. gnark-ffi's `build.rs` runs `go` with the inherited environment, and it adds
  `-ldflags` only on Windows.
- `-trimpath` makes `runtime.GOROOT()` return "", which gnark does not use.
- **Caveat.** gnark-ffi's build script only has `rerun-if-changed=go`, so a change to `GOFLAGS` does not
  rebuild a `libsp1gnark.a` that is already cached in `target/sp1-server`. Kit builds therefore need a
  fresh `target/sp1-server`. KIT-FINAL's build-3 reused build-1's partial target, which only works
  because both ran with the same settings. A `make` check that refuses a reused server target would be
  extra work, and is optional.
- `CARGO_TARGET_DIR` needs no change for the server.

For a rebuild **on another Mac or under another user**, the Rust side would also need
`--remap-path-prefix` for `CARGO_HOME`, `RUSTUP_HOME` and `SP1_DIR`, in
`CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS`, which `assemble-macos.sh` and `sp1-build-env.sh` already
set. It would also need `GOPATH` (covered by `-trimpath`) and identical CLT/`ld`, Go, Rust and Metal
compiler versions. That is a bigger step and is not needed to explain these two kits.

## Does it matter for release verification?

- **For users, no.** Users check the published tarball against `SHA256SUMS` (`shasum -c`). That check is
  over the bytes the release ships, not over a rebuild. The ad hoc signature is not a trust anchor either.
- **For an independent rebuild check ("this kit is commit X + fork Y"), yes, for now.** Today the server
  cannot be rebuilt to the same hash even on this Mac at the same paths, because of cause 2. A reviewer
  has to compare at the section level, as above, and accept the Go build ID, the GOROOT and their
  consequences. With the two settings, the server should be byte-reproducible on this Mac from a fresh
  server target (not yet measured end to end).
- The tarball would still not be byte-reproducible, because tar stores file mtimes (the kit servers'
  mtimes are 15:06 and 19:10). Per-file hashes, which `check-macos-kit.py` and the kit's own
  `SHA256SUMS` already give, are the right unit to compare.

## zk-miner binaries

These two kits cannot answer this, because their commits differ. From strings:
- **`zkminer`**: no worktree, target-dir or build-`HOME` path. The only absolute paths are the fixed
  `~/.cargo/registry`, `~/.cargo/git` and `~/.rustup` paths. Likely reproducible on this Mac. **Not
  measured.**
- **`zkminer-prove-sp1`**: likewise. Its only paths are `~/.cargo`, `~/.rustup` and
  `deps/sp1-metal`, and it has no Go. Likely reproducible on this Mac. **Not measured.**
- **`zkminer-prove-risc0-metal`**: **not path-reproducible.** It holds:
  - the build `HOME` about 74 times: `…/kitfinal/buildhome/.cargo/registry/src/…/risc0-zkvm-3.0.5/src/guest/…`,
    `risc0-zkp`, `risc0-binfmt`, `subtle`. These are panic locations inside the RISC Zero guest ELFs that
    `zkminer-prove-risc0/build.rs` embeds with `risc0_build`; the guest build uses the scratch `HOME`'s
    `.cargo`;
  - one `CARGO_TARGET_DIR` path: `…-KITF/target/release/build/risc0-circuit-rv32im-sys-…/out/metal/ef_tables.rs`
    (KIT-M5MAX: `…-KITM5/…`).

  So the embedded guests' bytes, and their image IDs, follow the build `HOME`. A mined job's program is the
  registry ELF, with its image id derived from those bytes (README, `program_mismatch`), so this should not
  affect job binding. This was not checked further. A fixed build `HOME` and target path, or the same
  remap, would fix it.

## Cleanup

`KS1C/repro`, which held the extracted kits, the stripped copies, the Go test archives and their
`GOCACHE`s, was deleted. No background process is left. Both kit tarballs are untouched: KIT-M5MAX
`abe119f0…`, KIT-FINAL `16139117…`.
