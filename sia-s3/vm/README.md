# sia-s3 as a whole-VM app

sia-s3 is a `wasi:cli/run` component (wasm32-wasip2) with no import outside the standard WASI 0.2 command world.
An Enclave Shield host on Linux runs only whole-VM apps, so this directory packages the same component into a VM image.
Inside the guest it runs under stock wasmtime, behind the platform's front. Published as sia-s3 0.1.12 (catalog index
11), it carries the 0.1.11 component (`bafybeigd3yo…capny`) unchanged. It moved deployment 0xef514ed3 from metal0 to the
NucBox on 2026-12-23.

## What is in the guest

| Path | What it is |
|---|---|
| `/vm/start` | Mounts `/proc`, `/sys` and a `/tmp` tmpfs. Sets up `eth0` statically on the host's address translation (10.0.2.15, gateway 10.0.2.2, DNS 10.0.2.3). Starts the front, then the launcher. The guest lives as long as the front does. |
| `/vm/vmfront` | The platform's front (`isolation/vmboot/front` in the enclave repository, built static). It terminates TLS on 8443 with a key that never leaves the guest, proxies to 127.0.0.1:8000, and serves the deployment's Secrets on 127.0.0.1:9447 once the relay has released them to this guest's report. |
| `/vm/launch` | `launch/`. It waits for the Secrets, then runs `wasmtime run -S cli -S tcp -S inherit-network -S allow-ip-name-lookup` with each Secret as an environment variable. It restarts the app when it exits and when the Secrets change; it reads them again every 5 minutes. It never logs a value. |
| `/vm/wasmtime` | The official wasmtime v51.0.0 release binary: the one `linux/host/image/prebuild.sh` pins. |
| `/vm/sia-s3.wasm` | The released component, pinned by its sha256. |
| `/vm/sia-s3.json` | The app's config (`ENCLAVE_CONFIG`). Credentials and the app key are `$NAME` references the app resolves from its environment. It holds no secret; a config change is a new image. |
| busybox, the C library, the CA bundle | Taken out of the platform kernel's root image (the one `build_boot.py` takes modules from) with debugfs. |

Outbound connections (the indexer, Sia hosts over SiaMux/TCP) leave directly through the host's address translation:
no SOCKS front, so `ENCLAVE_EGRESS` is unset. sia-s3 keeps no state; its index is rebuilt from the indexer at boot.

## Building

```bash
python3 -I sia-s3/vm/build_image.py app.json     # the app image: root.img, root.verity, APP.json
python3 -I isolation/vmboot/build_boot.py boot.json   # in the enclave repository: the Linux-host wrapper and IMAGE.json
```

`app.json` names `out`, `enclave` (a checkout), and `wasm`, `wasmtime`, `kernelRoot` and `mksquashfs`, each as
`{path|image, sha256}`; see the docstring. `boot.json` is the KVM Box one with `app` and `out` changed. The same inputs
give the same root hash. 0.1.12 is root `064f0769…`, launch digest `34c96fc7…`, guest SVN 1.

## Publishing

1. Write the manifest: `IMAGE.json` plus a `cid` beside each artifact (`ipfs add --cid-version=1 --only-hash`). The
   manifest's own CID is a raw block.
2. Put the five files, named by CID, where the host's `gateways` reach them (the NucBox's first gateway is
   `https://get.enclave.host/windows/lab-linuxhost/`).
3. The version config: `runtime: "sev-snp-vm"`, `image {rootHash, cmdlineSha256, manifest {cid, sha256, bytes}}`,
   `shield.launch [{launchDigest, guestSvn}]`, and the app's `_media`.
4. As the owner: `publishVersion` (cid = the manifest's), then `setAppRef` on the deployment. If the NucBox is to claim
   it, also set the gas reserve to an allowlist and make the NucBox's operator key a claimant.

The kit used for 0.1.12 is `~/enclave-prod/sia-s3-vm/` on warden (`build.mjs` simulates, `trezor-send.sh` signs).

## Testing without a host

The root runs in a chroot (`unshare -rm`, with `/dev` bound in). Start the launcher with
`-secrets http://127.0.0.1:<port>/secrets -port <p>` against a test endpoint that answers `{"secrets": {…}}`, then
send signed S3 requests (`curl --aws-sigv4 "aws:amz:auto:s3"`). A VM boot without a host report port runs up to the
launcher's wait; the front then exits and the guest powers off.
