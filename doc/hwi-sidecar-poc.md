# Bundled HWI sidecar proof of concept

This proof of concept bundles the command-line HWI application next to a
gui-qml application. It intentionally targets two native artifacts:

| Operating system | Architecture | Manifest values |
|---|---|---|
| Linux | x86_64 | `linux`, `x86_64` |
| macOS | Apple silicon | `macos`, `arm64` |

Each artifact is a PyInstaller `onedir` tree. This avoids depending on the
user's Python installation or Linux distribution packages at runtime.

## Build HWI

Use a Python version accepted by HWI's lock file and provide the target
`libusb` library explicitly:

```sh
cd HWI
python3.12 -m venv .venv
poetry install --sync
HWI_LIBUSB_PATH=/path/to/libusb-1.0.so.0 contrib/build_sidecar.sh
```

Use a target `libusb-1.0.dylib` path on macOS. The result is
`dist/hwi/hwi` plus `dist/hwi/hwi-manifest.json`. Build each target on its
target operating system and architecture; PyInstaller output is not
cross-platform.

On macOS, treat the manifest written by `build_sidecar.sh` as a draft. Apply
the final Apple code signatures to every Mach-O file in the sidecar, then run
`contrib/generate_sidecar_manifest.py dist/hwi` again before authorizing it.
Any later mutation invalidates the manifest.

## Authorize the artifact

The following helper is for local testing only. Production signing must use a
release-key service and must never expose the private key to the build worker.
The local helper requires its private-key file to have mode `0600` or stricter.

```sh
cd bitcoin
python3 contrib/hwi/sign_hwi_manifest.py \
  ../HWI/dist/hwi/hwi-manifest.json \
  --private-key-file /secure/path/to/hwi-manifest-private-key
```

The command prints the x-only public key and writes `hwi-manifest.sig`.

## Build and install Bitcoin Core

```sh
cmake -B build \
  -DBUNDLED_HWI_DIR="$PWD/../HWI/dist/hwi" \
  -DHWI_MANIFEST_PUBKEY=<x-only-public-key>
cmake --build build
cmake --install build --prefix /tmp/bitcoin-hwi
```

The Linux test package places HWI at `libexec/hwi` relative to its `bin`
directory. The macOS test app places it at
`Contents/MacOS/libexec/hwi`. Bitcoin Core discovers this path without
`-signer`, verifies the signature, schema, target tuple, HWI version, entry
point, complete file list, hashes, sizes, and internal symlinks immediately
before every launch, and rejects unlisted files.

## Guix and depends integration

`BUNDLED_HWI_DIR` is the first integration boundary. The production follow-up
should keep the Python dependency graph out of Bitcoin Core's depends tree:

1. Pin Python, Poetry, PyInstaller, HWI, all wheels or source archives, libusb,
   and build tools in an HWI Guix manifest.
2. Build each supported target artifact twice on independent workers and
   compare the unsigned trees and canonical manifests.
3. Run the HWI artifact through Bitcoin Core's binary security and symbol
   policy, with target-specific allowlists where required.
4. Publish content-addressed sidecar archives and Guix attestations.
5. Add a small Bitcoin Core depends package that downloads and verifies the
   appropriate archive, extracts it under the depends prefix, and supplies
   that directory as `BUNDLED_HWI_DIR`.

The depends package should consume a finalized artifact rather than reproduce
HWI's large Python dependency graph. Linux artifacts can be manifest-signed
before Core packaging. The macOS release flow must order operations as: sign
sidecar Mach-O files, generate and authorize the HWI manifest, install the
sidecar, then sign and notarize the outer app without recursively replacing
the sidecar signatures.

The gui-qml CI branch implements this ordering with ad-hoc signatures and an
ephemeral manifest key. Official Developer ID signing and notarization remain
outside this proof of concept.
