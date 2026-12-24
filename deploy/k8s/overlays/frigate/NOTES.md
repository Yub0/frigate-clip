# frigate-clip — `frigate` overlay runbook

Deploys `frigate-clip` into the pre-existing namespace `frigate`, next to Frigate, as a
single-replica `Recreate` pod on the host network. The overlay never creates the namespace.

## Prerequisites

- Namespace `frigate` exists with Frigate reachable at `http://frigate.frigate.svc:5000`
  and go2rtc restreams on port `8554` of the Frigate host.
- An MQTT broker reachable in-cluster (default `mqtt://mosquitto.frigate.svc:1883`). Edit
  `patch-config.yaml` if the broker service name or namespace differs.
- A cluster node on the **same layer-2 network (VLAN) as the Apple home hub** (HomePod or
  Apple TV). mDNS/Bonjour (`_hap._tcp`, UDP 5353 multicast) does not cross VLANs or guest
  Wi-Fi, and the pod uses `hostNetwork: true` so HomeKit discovery and SRTP reach the hub
  directly on the LAN.

## 1. Pin the node

Edit `deploy/k8s/overlays/frigate/kustomization.yaml` and replace
`REPLACE_WITH_LAN_NODE` with the node name from your cluster:

```bash
kubectl get nodes -o wide
kubectl get node <node-name> --show-labels
```

The patch uses the `kubernetes.io/hostname` node label; an equivalent `nodeSelector` in a
Deployment patch works if your cluster labels the LAN node differently.

## 2. Choose the image

The base references the local image `frigate-clip:latest` (built by the repo `Dockerfile`
or `docker compose build`). To run the published image, uncomment the `images:` block in
`kustomization.yaml` and set the registry path and tag.

## 3. Create the Secret

Never commit secret values. `base/secret.example.yaml` is an empty contract listing the
allowed keys only:

- `FRIGATE_API_TOKEN`, `FRIGATE_API_USERNAME`, `FRIGATE_API_PASSWORD`
- `FRIGATE_MQTT_USERNAME`, `FRIGATE_MQTT_PASSWORD`

The Deployment injects each key as an optional `secretKeyRef` env var; omitted keys are
simply unset. Create a gitignored `deploy/k8s/overlays/frigate/secret.env` (ignored by
`.gitignore` in this folder) with one `KEY=VALUE` line per credential, then:

```bash
kubectl create secret generic frigate-clip-secrets -n frigate \
  --from-env-file=deploy/k8s/overlays/frigate/secret.env \
  --dry-run=client -o yaml | kubectl apply -f -
```

`secret.example.yaml` is a documentation template only and is **not** listed in
`base/kustomization.yaml`. `kubectl apply -k` never renders or touches the Secret, so create it
with the command above before the first apply and update it with the same command later.

## 4. Render and apply

```bash
kubectl kustomize deploy/k8s/overlays/frigate >/dev/null
kubectl apply -k deploy/k8s/overlays/frigate
kubectl get pods -n frigate -l app.kubernetes.io/name=frigate-clip
```

The pod starts only after config validation, Frigate discovery (`GET /api/config`) and the
MQTT `ConnAck`. Watch startup logs:

```bash
kubectl logs -n frigate -l app.kubernetes.io/name=frigate-clip -f
```

## 5. Pair in Apple Home

1. Order of cameras is deterministic: Frigate cameras sorted by Frigate camera key, then
   manual `[[camera]]` entries in file order. Camera index `i` listens on
   `base_port + i` (51830, 51831, ...).
2. Open the Home app on an iPhone on the same LAN, tap **Add Accessory**, and enter the
   `setup_code` from the ConfigMap (`031-45-154` by default).
3. Confirm discovery with `dns-sd -B _hap._tcp` on another LAN host, or check mDNS from the
   node (host network exposes the advertisements on the LAN interface).
4. Repeat pairing once per camera. Pairings and HAP keys are stored in the PVC under
   `/var/lib/frigate-clip`. To re-pair a camera, stop the pod, delete its state file
   (`<state_key>.json`, where the state key is the Frigate camera key), restart, and remove
   the stale accessory from the Home app. Deleting the whole PVC loses every pairing.

## 6. Configuration is restart-only

The ConfigMap is mounted read-only at `/etc/frigate-clip/config.toml` and v1 has no config
file watcher. Config changes (including new Frigate cameras, which are discovered only at
startup) apply only after a pod restart:

```bash
kubectl apply -k deploy/k8s/overlays/frigate
kubectl rollout restart deployment/frigate-clip -n frigate
```

`Recreate` plus one replica prevents two pods from fighting over host ports and the
read-write-once state PVC during the restart.

## 7. Health, readiness, `/readyz` policy, and metrics

- `GET /healthz` on port `health_port` (`8080` in this overlay) returns `200 ok` while the process is alive; it backs the liveness probe, so an
  MQTT outage never restarts the pod.
- `GET /readyz` returns `200` only after startup finished, Frigate discovery succeeded and
  the MQTT `ConnAck` was received. **After a later MQTT disconnect, `/readyz` returns
  `503`** until the broker reconnects, so a broker blip removes the pod from readiness
  without restarting it. This is the documented v1 policy; confirm it after first deploy.
- `GET /statusz` returns JSON status (`ready`, `mqtt_connected`, per-camera motion and
  ingest state) without URLs or credentials.
- `GET /metrics` returns Prometheus text format (`frigate_clip_*` families, bounded
  `camera`/enum labels, no URLs, credentials, tokens, or payloads). Scrape it on the node
  LAN address and `health_port`; the endpoint has no auth, so restrict access.

Because the pod uses the host network and the config keeps `bind = "::"`, the health
server listens on all interfaces and exposes `/healthz`, `/readyz`, `/statusz`, and
`/metrics` on the node LAN (`http://<node-lan-ip>:<health_port>/...`). Keep `health_port`
free or override it in `patch-config.yaml` and update the probe port patch accordingly;
restrict the port to the monitoring/cluster network with node firewall rules, or set
`bind` to a specific address if LAN exposure is not wanted.

## 8. Firewall ports

Open on the node / LAN firewall toward the home hub and controllers:

| Port | Protocol | Purpose |
| --- | --- | --- |
| 5353 | UDP (multicast) | mDNS/Bonjour `_hap._tcp` discovery |
| 51830–51849 | TCP | HAP per-camera ports (`base_port + i`, 20 camera slots) |
| 51930–51949 | TCP | Legacy HAP ports for `legacy = "separate"` (`base_port + 100 + i`) |
| 8080 / 8081 | TCP | Health and metrics endpoints (`/healthz`, `/readyz`, `/statusz`, `/metrics`) |

With more than 20 cameras, extend the `hap-*`/`legacy-*` port lists in the Deployment and
the firewall range. Restrict the health/metrics port to the cluster/pod or monitoring
network if the node firewall allows it; Prometheus scrapes it on the node LAN IP.

## 9. State backup and restore

The PVC `frigate-clip-state` holds HAP identity keys and pairings. Losing it forces
re-pairing every camera in Apple Home.

Backup while the pod is stopped (single writer):

The PVC is ReadWriteOnce, so the temporary pod must run on the same LAN node as the Deployment.
Replace `REPLACE_WITH_LAN_NODE` with that node name (or the equivalent label used by the overlay).

```bash
kubectl apply -k deploy/k8s/overlays/frigate
kubectl scale deployment/frigate-clip -n frigate --replicas=0
kubectl wait --for=delete pod -n frigate -l app.kubernetes.io/name=frigate-clip --timeout=60s
kubectl run state-backup -n frigate --rm -i --restart=Never --image=busybox \
  --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"REPLACE_WITH_LAN_NODE"},"containers":[{"name":"state-backup","image":"busybox","command":["tar","czf","-","-C","/state","."],"stdin":false,"tty":false,"volumeMounts":[{"name":"state","mountPath":"/state"}]}],"volumes":[{"name":"state","persistentVolumeClaim":{"claimName":"frigate-clip-state"}}]}}' \
  > frigate-clip-state-$(date +%F).tar.gz
kubectl scale deployment/frigate-clip -n frigate --replicas=1
```

Restore into a fresh PVC (recreate `frigate-clip-state` first if needed) with the pod stopped;
the temporary pod runs as root only to extract and fix ownership back to `10001:10001`:

```bash
kubectl scale deployment/frigate-clip -n frigate --replicas=0
kubectl wait --for=delete pod -n frigate -l app.kubernetes.io/name=frigate-clip --timeout=60s
kubectl run state-restore -n frigate --rm -i --restart=Never --image=busybox \
  --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"REPLACE_WITH_LAN_NODE"},"containers":[{"name":"state-restore","image":"busybox","command":["sh","-c","mkdir -p /state && tar xzf - -C /state && chown -R 10001:10001 /state"],"stdin":true,"tty":false,"securityContext":{"runAsUser":0},"volumeMounts":[{"name":"state","mountPath":"/state"}]}],"volumes":[{"name":"state","persistentVolumeClaim":{"claimName":"frigate-clip-state"}}]}}' \
  < frigate-clip-state-$(date +%F).tar.gz
kubectl scale deployment/frigate-clip -n frigate --replicas=1
kubectl rollout status deployment/frigate-clip -n frigate
kubectl exec -n frigate deploy/frigate-clip -- stat -c '%u:%g %a %n' /var/lib/frigate-clip/*
```

The `stat` output must show `10001:10001` owned state files. Keep backups out of git; they
contain pairing keys.

## 10. Resource targets for 4 cameras (idle)

Declared bounds: requests `cpu: 100m`, `memory: 128Mi`; limits `cpu: "1"`, `memory: 512Mi`.
Tune them with a Deployment patch in the overlay.

Idle targets with 4 discovered cameras and no active live session:

- CPU under **1% of one core**
- RSS at or below **100 MB**, no unbounded growth over 24 h

Measure from the node (host network means container metrics map cleanly) or with metrics:

```bash
kubectl top pod -n frigate -l app.kubernetes.io/name=frigate-clip
```

For a 24 h soak, sample every 15 minutes and also check `/statusz`.

## 11. Opt-in VAAPI (`/dev/dri`) patch

VAAPI offload is optional and requires an Intel GPU on the pinned node. When enabling it,
set `hwaccel = "vaapi"` in `patch-config.yaml`, find the node's `render` group GID
(`getent group render` on the node), and add this patch to `kustomization.yaml`:

```yaml
patches:
  - target:
      kind: Deployment
      name: frigate-clip
    patch: |-
      - op: add
        path: /spec/template/spec/securityContext/supplementalGroups
        value: [REPLACE_WITH_RENDER_GID]
      - op: add
        path: /spec/template/spec/containers/0/volumeMounts/-
        value:
          name: dri
          mountPath: /dev/dri
      - op: add
        path: /spec/template/spec/volumes/-
        value:
          name: dri
          hostPath:
            path: /dev/dri
            type: Directory
```

Without this patch the container cannot access `/dev/dri` and must keep
`hwaccel = "none"`. Verify inside the pod with `vainfo` (included on amd64 images).
