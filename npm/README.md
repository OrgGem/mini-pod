# mini-pod on npm

Install the CLI and daemon with Node.js 18 or later. As checked on 2026-11-29,
npm `latest` is **0.1.0**, while GitHub provides **v0.1.2**. See
[release status](https://github.com/OrgGem/mini-pod/blob/main/docs/status.md)
before choosing a distribution; the v0.1.2 npm publish job failed.

```sh
npm install -g @orggem/mini-pod
sandbox-cli --help
sandboxd --help
```

Prebuilt binaries are provided for Windows x64, Linux x64/arm64 (glibc), and macOS x64/arm64. Alpine Linux and other musl-based systems are not supported by these binaries. Do not omit optional dependencies when installing the package.

The npm package does not include QEMU or a signed guest runtime bundle. Install or supply those separately, start `sandboxd serve` with a trusted bundle and public key, then connect with `sandbox-cli`. See the [mini-pod README](https://github.com/OrgGem/mini-pod#readme) for configuration and examples.
