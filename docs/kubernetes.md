# Kubernetes deployment

The Helm chart in [`charts/frigate-clip`](../charts/frigate-clip) is the only supported Kubernetes
deployment path. It renders a single-replica `Recreate` pod on the host network, a read-only
`ConfigMap`, an optional `PersistentVolumeClaim`, and an optional metrics `Service`. The chart
never renders a `Namespace` or a `Secret`.

Published chart releases are available on GHCR after a release tag:

```text
oci://ghcr.io/yub0/charts/frigate-clip
```

## Prerequisites

- **Helm 3 or newer** (`helm version`). The local `scripts/validate-chart.sh` uses Helm 4.
- **Namespace `frigate`** with Frigate reachable at `http://frigate.frigate.svc:5000` and go2rtc
  restreams on port `8554` of the Frigate host.
- **MQTT broker** reachable in-cluster (chart default `mqtt://mosquitto.frigate.svc:1883`). Change
  `config.frigate.mqttUrl` if the broker service name or namespace differs.
- **LAN node** on the same layer-2 network (VLAN) as the Apple home hub (HomePod or Apple TV).
  mDNS/Bonjour (`_hap._tcp`, UDP 5353 multicast) does not cross VLANs or guest Wi-Fi, and the pod
  uses `hostNetwork: true` so HomeKit discovery and SRTP reach the hub directly on the LAN.
- **LAN node name** from `kubectl get nodes -o wide`. The chart example pins the pod with
  `nodeSelector: {kubernetes.io/hostname: <node-name>}`.

## 1. Create the namespace

```bash
kubectl create namespace frigate
```

You can also pass `--create-namespace` to `helm install` or `helm upgrade`. The chart itself does not
create the namespace.

## 2. Create the Secret

Never commit secret values. The chart injects these five optional `secretKeyRef` keys from
`secrets.existingSecret` (default `frigate-clip-secrets`):

- `FRIGATE_API_TOKEN`, `FRIGATE_API_USERNAME`, `FRIGATE_API_PASSWORD`
- `FRIGATE_MQTT_USERNAME`, `FRIGATE_MQTT_PASSWORD`

Omitted keys are simply unset. Create a local, untracked env file at the repository root, for
example `secret.env` (ignored by the root `.gitignore`; never commit it), with one `KEY=VALUE` line
per credential, then:

```bash
kubectl create secret generic frigate-clip-secrets -n frigate \
  --from-env-file=secret.env \
  --dry-run=client -o yaml | kubectl apply -f -
```

Create the Secret before the first install and update it with the same command later. Helm never
renders or modifies the Secret, and credentials must never be placed in `values.yaml` or the
ConfigMap.

## 3. Configure values

Render the defaults to a local `values.yaml` and edit it.

From the published OCI chart:


```bash
helm show values oci://ghcr.io/yub0/charts/frigate-clip --version 0.1.1 > values.yaml
```


From the local chart:


```bash
helm show values ./charts/frigate-clip > values.yaml
```

Minimal example for a node on the LAN:

```yaml
nodeSelector:
  kubernetes.io/hostname: <node-name>

config:
  server:
    setupCode: "031-45-154"          # change before pairing
  frigate:
    url: "http://frigate.frigate.svc:5000"
    mqttUrl: "mqtt://mosquitto.frigate.svc:1883"
    cameras: ["front", "driveway"]
    labels: ["person"]
```

The root `.gitignore` ignores `/values.yaml` at the repository root; keep it out of git if you
store it elsewhere or it contains camera URLs with credentials or other private details.
The chart schema rejects unknown keys, including secret-like keys such as `apiToken`.

### Values overview

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/yub0/frigate-clip` | Container image repository. |
| `image.tag` | chart `appVersion` | Image tag. Ignored when `image.digest` is set. |
| `image.digest` | `""` | Optional image digest pin (`sha256:...`). |
| `replicaCount` | `1` | Must stay `1` (`Recreate`, host ports, ReadWriteOnce state). |
| `hostNetwork` | `true` | Share the node network for mDNS and HAP/SRTP. |
| `nodeSelector` | `{}` | Pin to the LAN node, for example `kubernetes.io/hostname`. |
| `config.server.setupCode` | `"031-45-154"` | HomeKit pairing code `DDD-DD-DDD`. |
| `config.server.stateDir` | `/var/lib/frigate-clip` | State mount path; keep aligned with the TOML. |
| `config.server.bind` | `"::"` | Listen address. Use `"0.0.0.0"` for IPv4 only. |
| `config.server.basePort` | `51830` | Camera `i` listens on `basePort + i`. |
| `config.server.healthPort` | `8080` | Health and metrics port used by probes and metrics Service. |
| `config.server.hwaccel` | `none` | `"vaapi"` requires `vaapi.enabled: true`. |
| `config.frigate.enabled` | `true` | Omit `[frigate]` when `false`; requires at least one manual camera. |
| `config.frigate.url` / `mqttUrl` | in-cluster defaults | Frigate API and MQTT URLs. |
| `config.frigate.cameras` / `labels` / `zones` / `minScore` | empty / `0.0` | Discovery filters. |
| `config.cameras` | `[]` | Manual `[[camera]]` entries (`name`, `main`, `sub`, optional `motion`, `snapshot`). |
| `secrets.existingSecret` | `frigate-clip-secrets` | Secret read by the optional env vars. |
| `persistence.enabled` | `true` | Mount a state volume instead of `emptyDir`. |
| `persistence.existingClaim` | `""` | Reuse an existing PVC instead of creating one. |
| `persistence.size` | `1Gi` | Size of the chart-managed PVC. |
| `persistence.keepOnUninstall` | `true` | Keep the chart-managed PVC on `helm uninstall`. |
| `ports.hapSlots` / `legacySlots` | `20` / `20` | Generated HAP and legacy port slots. |
| `resources` | `100m`/`128Mi` requests, `1`/`512Mi` limits | CPU and memory bounds. |
| `vaapi.enabled` / `renderGid` / `devicePath` | `false` / `null` / `/dev/dri` | Opt-in VAAPI host device mount. |
| `metrics.enabled` | `false` | Adds Prometheus scrape annotations to the pod. |
| `metrics.service.enabled` | `false` | Creates Service `frigate-clip-metrics` on the health port. |
| `env` / `extraEnv` / `extraEnvFrom` | `RUST_LOG=info` / empty | Extra environment configuration. |

The chart rejects `replicaCount != 1`, `hsv3: true` with `config.frigate.enabled: true`, VAAPI
settings that disagree with `config.server.hwaccel`, unknown values, out-of-range ports, duplicate
generated ports, and `healthPort` collisions with the HAP or legacy ranges.

## 4. Install or upgrade

### From the published OCI chart

The OCI chart is available after a release tag is published:

```bash
helm install frigate-clip oci://ghcr.io/yub0/charts/frigate-clip \
  --version 0.1.1 -n frigate -f values.yaml
```

### From the local chart

```bash
helm install frigate-clip ./charts/frigate-clip -n frigate -f values.yaml
```

### Upgrade

```bash
helm upgrade --install frigate-clip oci://ghcr.io/yub0/charts/frigate-clip \
  --version 0.1.1 -n frigate -f values.yaml
```

For a local checkout, replace the OCI reference with `./charts/frigate-clip`.

Check the rollout and startup logs:

```bash
kubectl get pods -n frigate -l app.kubernetes.io/name=frigate-clip
kubectl logs -n frigate -l app.kubernetes.io/name=frigate-clip -f
```

The pod starts only after config validation, Frigate discovery (`GET /api/config`), and the MQTT
`ConnAck`.

### Rollback

```bash
helm history frigate-clip -n frigate
helm rollback frigate-clip <revision> -n frigate
```

You can also `helm upgrade` back to the previous chart `--version` and image tag or digest. Pairings
and the state PVC are unchanged across patch and minor releases.

### Uninstall and PVC retention

```bash
helm uninstall frigate-clip -n frigate
```

By default `persistence.keepOnUninstall: true` sets `helm.sh/resource-policy: keep` on the
chart-managed PVC `frigate-clip-state`, so `helm uninstall` retains it. A pre-existing PVC used via
`persistence.existingClaim` is never owned by the chart and is also retained. To delete state
explicitly (this loses every pairing):

```bash
kubectl delete pvc frigate-clip-state -n frigate
```

If you set `persistence.keepOnUninstall: false`, Helm deletes its chart-managed PVC on uninstall.

## 5. Host network, mDNS, and VLAN

The pod runs with `hostNetwork: true` and `dnsPolicy: ClusterFirstWithHostNet`, so HomeKit
discovery and SRTP reach the hub directly on the node LAN interface. Pin the pod to a node on the
same layer-2 network as the home hub. Check discovery with `dns-sd -B _hap._tcp` on another LAN
host or from the node.

## 6. Pair in Apple Home

1. Camera order is deterministic: Frigate cameras sorted by Frigate camera key, then manual
   `config.cameras` entries in file order. Camera index `i` listens on `base_port + i`
   (51830, 51831, ...).
2. Open the Home app on an iPhone on the same LAN, tap **Add Accessory**, and enter
   `config.server.setupCode`.
3. Confirm discovery with `dns-sd -B _hap._tcp` on another LAN host, or check mDNS from the node.
4. Repeat pairing once per camera. Pairings and HAP keys are stored in the PVC under
   `config.server.stateDir` (`/var/lib/frigate-clip`). To re-pair a camera, stop the pod, delete its
   state file (`<state_key>.json`, where the state key is the Frigate camera key), restart, and
   remove the stale accessory from the Home app. Deleting the PVC loses every pairing.

## 7. Configuration is restart-only

The `ConfigMap` is mounted read-only at `/etc/frigate-clip/config.toml` and v1 has no config file
watcher. Config changes (including new Frigate cameras, which are discovered only at startup) apply
only after a pod restart. The pod template includes a `checksum/config` annotation, so `helm
upgrade` with changed config values rolls the pod automatically. To force a restart:

```bash
kubectl rollout restart deployment/frigate-clip -n frigate
```

`Recreate` plus one replica prevents two pods from fighting over host ports and the
ReadWriteOnce state PVC during the restart.

## 8. Health, readiness, `/readyz` policy, and metrics

The chart always sets `config.server.healthPort` (default `8080`). The probes use that port:

- `GET /healthz` returns `200 ok` while the process is alive; it backs the liveness probe, so an
  MQTT outage never restarts the pod.
- `GET /readyz` returns `200` only after startup finished, Frigate discovery succeeded, and the
  MQTT `ConnAck` was received. **After a later MQTT disconnect, `/readyz` returns `503`** until the
  broker reconnects, so a broker blip removes the pod from readiness without restarting it. This is
  the documented v1 policy; confirm it after first deploy.
- `GET /statusz` returns JSON status (`ready`, `mqtt_connected`, per-camera motion and ingest state)
  without URLs or credentials.
- `GET /metrics` returns Prometheus text format (`frigate_clip_*` families, bounded `camera`/enum
  labels, no URLs, credentials, tokens, or payloads). Scrape it on the node LAN address and
  `healthPort`; the endpoint has no auth, so restrict access.

Because the pod uses the host network and the default config keeps `bind = "::"`, the health server
listens on all interfaces and exposes `/healthz`, `/readyz`, `/statusz`, and `/metrics` on the node
LAN (`http://<node-lan-ip>:<healthPort>/...`). Keep `healthPort` free, or change it in values; the
probes and metrics Service follow it automatically. Restrict the port to the monitoring/cluster
network with node firewall rules, or set `config.server.bind` to a specific address if LAN exposure
is not wanted.

Expose Prometheus metrics with:

```yaml
metrics:
  enabled: true          # adds prometheus.io/scrape, port, and path pod annotations
  service:
    enabled: true        # creates Service frigate-clip-metrics on healthPort
    type: ClusterIP
```

## 9. Firewall ports

Open on the node / LAN firewall toward the home hub and controllers:

| Port | Protocol | Purpose |
| --- | --- | --- |
| 5353 | UDP (multicast) | mDNS/Bonjour `_hap._tcp` discovery |
| `base_port`..`base_port + hapSlots - 1` | TCP | HAP per-camera ports (default `51830`..`51849`, 20 slots) |
| `base_port + 100`..`base_port + 100 + legacySlots - 1` | TCP | Legacy HAP ports for `legacy = "separate"` (default `51930`..`51949`) |
| `health_port` | TCP | Health and metrics endpoints (`/healthz`, `/readyz`, `/statusz`, `/metrics`), default `8080` |

With more than 20 cameras, extend `ports.hapSlots` / `ports.legacySlots` (or `base_port`) in values
and the firewall range. Restrict the health/metrics port to the cluster/pod or monitoring network
if the node firewall allows it; Prometheus scrapes it on the node LAN IP.

## 10. State backup and restore

The PVC `frigate-clip-state` holds HAP identity keys and pairings. Losing it forces re-pairing every
camera in Apple Home. Keep backups out of git; they contain pairing keys.

Backup while the pod is stopped (single writer). The PVC is ReadWriteOnce, so the temporary pod
must run on the same LAN node as the Deployment; replace `<node-name>` with that node name:

```bash
kubectl scale deployment/frigate-clip -n frigate --replicas=0
kubectl wait --for=delete pod -n frigate -l app.kubernetes.io/name=frigate-clip --timeout=60s
kubectl run state-backup -n frigate --rm -i --restart=Never --image=busybox \
  --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"<node-name>"},"containers":[{"name":"state-backup","image":"busybox","command":["tar","czf","-","-C","/state","."],"stdin":false,"tty":false,"volumeMounts":[{"name":"state","mountPath":"/state"}]}],"volumes":[{"name":"state","persistentVolumeClaim":{"claimName":"frigate-clip-state"}}]}}' \
  > frigate-clip-state-$(date +%F).tar.gz
kubectl scale deployment/frigate-clip -n frigate --replicas=1
```

Restore into the existing PVC (recreate `frigate-clip-state` first if needed) with the pod stopped;
the temporary pod runs as root only to extract and fix ownership back to `10001:10001`:

```bash
kubectl scale deployment/frigate-clip -n frigate --replicas=0
kubectl wait --for=delete pod -n frigate -l app.kubernetes.io/name=frigate-clip --timeout=60s
kubectl run state-restore -n frigate --rm -i --restart=Never --image=busybox \
  --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"<node-name>"},"containers":[{"name":"state-restore","image":"busybox","command":["sh","-c","mkdir -p /state && tar xzf - -C /state && chown -R 10001:10001 /state"],"stdin":true,"tty":false,"securityContext":{"runAsUser":0},"volumeMounts":[{"name":"state","mountPath":"/state"}]}],"volumes":[{"name":"state","persistentVolumeClaim":{"claimName":"frigate-clip-state"}}]}}' \
  < frigate-clip-state-$(date +%F).tar.gz
kubectl scale deployment/frigate-clip -n frigate --replicas=1
kubectl rollout status deployment/frigate-clip -n frigate
kubectl exec -n frigate deploy/frigate-clip -- stat -c '%u:%g %a %n' /var/lib/frigate-clip/*
```

The `stat` output must show `10001:10001` owned state files.

## 11. Resource targets for 4 cameras (idle)

The chart defaults match the previous manifests: requests `cpu: 100m`, `memory: 128Mi`; limits
`cpu: "1"`, `memory: 512Mi`. Override `resources.requests` and `resources.limits` in values.

Idle targets with 4 discovered cameras and no active live session:

- CPU under **1% of one core**
- RSS at or below **100 MB**, no unbounded growth over 24 h

Measure from the node (host network maps container metrics cleanly) or with metrics:

```bash
kubectl top pod -n frigate -l app.kubernetes.io/name=frigate-clip
```

For a 24 h soak, sample every 15 minutes and also check `/statusz`.

## 12. Opt-in VAAPI (`/dev/dri`)

VAAPI offload is optional and requires an Intel GPU on the pinned node. Find the node's `render`
group GID (`getent group render` on the node), then enable both settings in values:

```yaml
config:
  server:
    hwaccel: vaapi
vaapi:
  enabled: true
  renderGid: <render-gid>
```

The chart adds `supplementalGroups: [<render-gid>]` and mounts the `/dev/dri` host path. Without
this opt-in the container cannot access `/dev/dri` and must keep `hwaccel = "none"`. Verify inside
the pod with `vainfo` (included on amd64 images).

## 13. Migrating from kustomize

The old `deploy/k8s` manifests have been removed; the Helm chart is the only deployment source.
Existing state PVCs are named `frigate-clip-state`.

**Do not run `kubectl delete -k deploy/k8s/overlays/frigate`** during migration: that deletes the
PVC and loses every pairing.

Preserve the PVC and delete only the old `Deployment` and `ConfigMap`:

```bash
kubectl delete deployment frigate-clip configmap frigate-clip-config -n frigate
```

Then install the chart against the existing claim:

```bash
helm install frigate-clip oci://ghcr.io/yub0/charts/frigate-clip \
  --version 0.1.1 -n frigate -f values.yaml \
  --set persistence.existingClaim=frigate-clip-state
```

Keep `config.server.stateDir` at `/var/lib/frigate-clip` so the state mount matches the files in
the existing PVC. Reuse the existing Secret `frigate-clip-secrets`; the same five optional keys
apply. The chart skips PVC creation when `persistence.existingClaim` is set and mounts the named
PVC read-write at `stateDir`.
