# Docker image bundles (export → appliance load)

## Finding (r1-rc1 preload failure)

Compose pins third-party images as `name:tag@sha256:<digest>`. After
`export-images.sh` ran on a build host with the **containerd image store**
(`driver-type io.containerd.snapshotter.v1`, Docker 29.x), every bundle loaded
on the appliance, but `amastan_verify_docker_images_present` failed for all
digest-pinned refs. Local `amastan/*:<git_ref>` and `goblin-*:<PIN>` (tag-only)
passed.

**Root cause (two parts):**

1. **`docker save "$img"` when `$img` contains `@sha256:`** — Moby’s
   containerd-integration deliberately does **not** persist the repository/name
   reference when the save argument is digest-selected (moby#46533,
   `TestSaveLoadNoTag`). The tarball still carries layer data; `docker load` may
   not restore an index entry for `name@sha256:digest`, so
   `docker image inspect name@sha256:digest` fails even though a `name:tag`
   might exist.

2. **Appliance Docker was unpinned** (`00-install-docker.sh` installed latest
   `docker-ce` with **no** `/etc/docker/daemon.json`). Upgraded installs keep
   the **legacy graph driver** until `features.containerd-snapshotter` is
   enabled. Save/load across different store types does not reliably restore
   registry digest aliases (`RepoDigests`); compose interpolation and
   `docker compose … --pull never` require digest resolution offline.

**What works:** Build host and appliance both use the containerd image store;
export saves each image by **tag reference** (`name:tag`, stripping `@sha256:`).
On the containerd store, `docker pull name:tag@sha256:digest` often leaves only
the digest alias — export runs `docker tag name@sha256:digest name:tag` (same
image ID) before `docker save`. If `name:tag` already exists on the build host
but points at a **different** image, export **temporarily** retags, saves, then
restores the host tag to the prior image ID (trap on RETURN/EXIT; images are
never deleted). After `docker load` on the appliance, digest
inspect may still need a one-time `docker pull name@sha256:digest` during the
**packer image build** (03-preload-images, network available); that pull resolves
manifests and indexes the digest from local layers (no customer-runtime pull).

**Customer / runtime:** Image build (`03-preload-images`) writes
`/var/lib/amastan/images/.preload-done` after `amastan_finalize_preloaded_docker_images`
succeeds, then deletes the `*.tar.zst` build bundles (images remain in the Docker
store; manifest stays at `/var/lib/amastan/preloaded-images-manifest.json`).

`amastan-stack-up` skips bundle file checks and `docker load` when that stamp
exists; it still runs `amastan_verify_docker_images_present` and
`amastan_verify_compose_product_images_present` (inspect only, no pull), then
`docker compose up --pull never`. Without the stamp, bundles under
`/var/lib/amastan/images` are required as before.

## Appliance policy

- Pin `docker-ce`, `docker-ce-cli`, `containerd.io`, and `docker-compose-plugin`
  in `packaging/image/docker-engine-versions.env` + `00-install-docker.sh`.
- Set `/etc/docker/daemon.json`:

  ```json
  {
    "features": {
      "containerd-snapshotter": true
    },
    "default-address-pools": [
      {"base": "172.17.0.0/16", "size": 16},
      {"base": "172.18.0.0/15", "size": 16},
      {"base": "172.20.0.0/14", "size": 16},
      {"base": "172.24.0.0/14", "size": 16},
      {"base": "172.28.0.0/15", "size": 16},
      {"base": "172.30.128.0/17", "size": 20},
      {"base": "172.31.128.0/17", "size": 20}
    ]
  }
  ```

  before relying on preloaded images (restart `docker` after write).
- `default-address-pools` (finding W6R-ENVOY-REACH): every Docker network the appliance creates comes from
  inside `172.16.0.0/12`, which the proxy guard denies. Docker's built-in list ends with `192.168.0.0/16`;
  once its 172 pools are used up, a network such as swg-network (no fixed subnet) would land there, outside
  the deny list, and Envoy refuses to start. The pools keep Docker's usual first choices (`172.17.0.0/16`,
  then `172.18`-`172.29` as `/16`s), then `/20`s from `172.30.128.0/17` and `172.31.128.0/17`: 29 networks,
  more than the 15 of Docker's default 172 pools, and clear of every fixed compose subnet (`172.30.0.0/24`
  goblin sessions, `172.31.1.0/28` goblin hop, `172.31.2.0/29` tls-bump, `172.31.3.0/29` ai-guard;
  `10.213.80.0/24` Keycloak is outside the range). One function sets them, `amastan_docker_pin_address_pools`
  in `scripts/lib-provision.sh`, on both paths of `00-install-docker.sh`: a fresh install (before its one Docker
  restart), and Docker already present (a re-run, or a base image with Docker), where it changes the pools
  only, restarts Docker only if the file changed, and stops the build on a daemon.json that is not a JSON
  object. `00b-install-runsc.sh` merges `runtimes` into the file and keeps them. Docker applies them to
  networks it creates afterwards: new images, not the networks of a box
  that already runs. Checked by `tests/scripts/test_w6r_envoy_reach_docker_pools_static.py`.

## Export policy

See `scripts/release/lib-docker-image-bundle.sh`:

- Resolve `image@sha256:digest` → `docker tag` digest→`name:tag` when tag missing
  (ID check), then `docker save` **`name:tag`** only (never `@sha256:` argument).
- Record `image_id` on each manifest row for post-load verification.

## Post-load (image build only)

`amastan_finalize_preloaded_docker_images` in 03-preload-images may run
`docker pull name@sha256:digest` when the digest alias is missing after load
(build VM has network). Not used on shipped appliances at stack-up time.