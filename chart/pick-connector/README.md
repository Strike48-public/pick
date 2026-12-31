# pick-connector

Helm chart for the headless Pick connector.

```bash
helm repo add pick https://strike48-public.github.io/pick
helm install pick pick/pick-connector
```

All settings are in [`values.yaml`](values.yaml). This page covers the ones
that matter for an in-cluster install and on upgrade.

## Matrix in the same cluster

A cluster service resolves to a private address, which Pick refuses by default.
Its gRPC and HTTP ports usually differ too, so Pick cannot derive one from the
other. Set all three:

```yaml
connector:
  strikeUrl: grpc://studio-app.default.svc:50061
  matrixApiUrl: http://studio-app.default.svc:4000
  allowPrivateIps: true
```

`allowPrivateIps` also lets scan tools reach private and loopback targets. See
the comment in `values.yaml` for what it relaxes.

## Command sandbox

`pick.sandbox.enabled` (default `true`) runs tool commands in Pick's command
sandbox. When it is on, Pick downloads and sets up the sandbox rootfs (about
770 MB) at start, under `HOME` (`/data/connector`), and advertises engagement
isolation only once a command runs in it. Set it to `false` to run tools
directly in the container (`DISABLE_SANDBOX=true`): nothing is set up at start
and no engagement isolation is advertised.

## Data volume size

With `persistence.enabled=true`, the data volume holds the saved credentials
and settings, and the sandbox rootfs when the sandbox is on.
`persistence.size` defaults to `2Gi`. Earlier versions of the chart defaulted to
`256Mi`, which cannot hold the rootfs.

`persistence.size` applies to new installs. An upgrade keeps the size of the
existing claim, because many storage classes cannot resize a volume and the
upgrade would fail. An install made with the old `256Mi` default therefore
stays at `256Mi`, and the sandbox cannot be set up on it. Do one of:

- Set `pick.sandbox.enabled=false` and keep the volume as it is.
- On a storage class that can resize volumes (`allowVolumeExpansion: true`),
  set `persistence.resizeExisting=true` to grow the claim to
  `persistence.size`.
- Scale the deployment to 0, delete the claim (the one ending in `-data`;
  this deletes the saved credentials and settings), and upgrade again, which
  creates it at `persistence.size`.

The chart finds the existing claim with `lookup`, which needs access to the
cluster. `helm template`, a client-side dry run, and tools that render with
`helm template` (such as Argo CD) always render `persistence.size`. With those,
set `persistence.size` to the existing claim's size, or use one of the options
above.
