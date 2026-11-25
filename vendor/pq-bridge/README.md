# vendor/pq-bridge — packaged bridge binaries

Drop platform binaries here before `scripts/build-package.sh`:

    yakos-pq-bridge-linux-x64       ELF (x86_64)
    yakos-pq-bridge-linux-arm64     ELF (aarch64)
    yakos-pq-bridge-win-x64.exe     PE (x86_64 Windows)
    yakos-pq-bridge-darwin-arm64    Mach-O (Apple Silicon)

The zip ships whatever is staged — one package serves every target.
`yakmesh-run` resolves `vendor/pq-bridge/<platform>-<arch>` first,
then legacy root drops (`yakos-pq-bridge[.exe|-YYYYMMDD]`).

Binaries themselves are gitignored — the repo stays source-only;
`build-package.sh` also lifts legacy root drops into this layout.

## Building (Linux is the master build host)

From `~/Desktop/YakOS/yakos-pq-bridge` (crate + sibling path-deps):

    # linux-x64 (native)
    cargo build --release
    cp target/release/yakos-pq-bridge vendor/pq-bridge/yakos-pq-bridge-linux-x64

    # win-x64 — MinGW cross (toolchain: rustup target x86_64-pc-windows-gnu
    # + gcc-mingw-w64-x86-64, both installed on abl)
    cargo build --release --target x86_64-pc-windows-gnu
    cp target/x86_64-pc-windows-gnu/release/yakos-pq-bridge.exe \
       vendor/pq-bridge/yakos-pq-bridge-win-x64.exe

    # linux-arm64 — BLOCKED: yakos-ntt-kernel is hard x86_64
    # (std::arch::x86_64 / AVX512 silicon path, no NEON fallback).
    # Needs a real port, not a build flag. Cross toolchain IS installed
    # (rustup aarch64-unknown-linux-gnu + gcc-aarch64-linux-gnu).

    # darwin-arm64 — needs osxcross + Apple SDK; not set up here.

cfg() layout: cfg(windows) pulls winreg (PnP PCI enum), cfg(not(windows))
pulls yakos-gpu-crypto (dlopen libcuda — CPU-only triad on Windows is by
design, reported honestly via /status).
