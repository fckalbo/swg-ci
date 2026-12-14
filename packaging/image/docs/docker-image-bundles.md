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
  { "features": { "containerd-snapshotter": true } }
  ```

  before relying on preloaded images (restart `docker` after write).

## Export policy

See `scripts/release/lib-docker-image-bundle.sh`:

- Resolve `image@sha256:digest` → `docker tag` digest→`name:tag` when tag missing
  (ID check), then `docker save` **`name:tag`** only (never `@sha256:` argument).
- Record `image_id` on each manifest row for post-load verification.

## Post-load (image build only)

`amastan_finalize_preloaded_docker_images` in 03-preload-images may run
`docker pull name@sha256:digest` when the digest alias is missing after load
(build VM has network). Not used on shipped appliances at stack-up time.