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
Builds come from the YakOS crate (`yakos-pq-bridge/`, cargo).
