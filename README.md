# cert-rotator

A Kubernetes operator, written in Go, that automatically renews kubeadm control-plane certificates in self-hosted clusters. It runs as a DaemonSet on control-plane nodes and is configured through a `CertRotationConfig` custom resource.

> **Status: alpha (`v1alpha1`).** The API and behavior may change. Run it with `dryRun: true` first, and read [Limitations](#limitations-and-roadmap) before using it on a cluster you care about.

## Why cert-rotator?

Control-plane certificates issued by kubeadm are valid for one year by default. When they expire, the API server stops accepting connections. The usual options all leave gaps:

- `kubeadm certs renew`: a manual command, with no automation
- `kubeadm upgrade`: renews certs as a side effect, but only if you upgrade at least once a year
- `--rotate-certificates`: covers kubelet certs only, not control-plane certs
- `cert-manager`: manages certs stored as Kubernetes Secrets, not kubeadm's PKI files on disk
- Cron scripts: no rollback, no health checks, no visibility into status

cert-rotator renews these certs in-cluster, with a backup before every change, health checks after it, and automatic rollback if anything fails.

## How it's deployed

- A **`CertRotationConfig` CRD** defines the rotation policy: threshold, check interval, dry run, paths, health-check tuning and notifications.
- A **DaemonSet** schedules one pod on each control-plane node, using a `node-role.kubernetes.io/control-plane` node selector and toleration. Each pod mounts its node's `/etc/kubernetes` directories via `hostPath`.
- Each pod learns its node name from the downward API (`MY_NODE_NAME` ← `spec.nodeName`) and **reconciles only its own node's certificates**. Leader election is disabled by default, because no single pod can reach every node's files.
- Every pod writes its results to `status.nodes[<node>]` in the CR (cert expiry, phase, backup path, last check, last renewal). Cluster-wide `CertsHealthy`, `RenewalInProgress` and `CriticalFailure` conditions are rolled up from those entries.

```bash
kubectl get certrotationconfig
kubectl describe certrotationconfig default
```

### Example CR

```yaml
apiVersion: cert-rotator.tejeswar0625.dev/v1alpha1
kind: CertRotationConfig
metadata:
  name: default
spec:
  thresholdDays: 30
  checkIntervalHours: 24
  dryRun: true          # start here; set to false once the dry run looks right
```

## Features

- **No kubeadm dependency.** Reads expiry with `crypto/x509`, generates new keys and signs them with the existing CAs using Go's standard crypto library, copying each cert's SANs and key usages exactly.
- **Backup before any write.** Certs and kubeconfigs are copied to a timestamped directory, and the backup path is recorded in the CR status before anything is changed.
- **Per-node automatic rollback.** If a write, static-pod restart or health check fails, the node's backup is restored, its static pods are restarted and its health is checked again.
- **Fail-safe stop.** If rollback also fails, the node is marked `Critical` and no further attempts are made until the status is cleared manually.
- **Health checks** with retries against the local etcd (2379), kube-apiserver (6443), kube-controller-manager (10257) and kube-scheduler (10259).
- **Ordered static-pod restarts** by annotating the manifests: etcd → kube-apiserver → kube-controller-manager → kube-scheduler.
- **Dry run.** Detects certs and takes a backup, then logs what it would do without writing certs or restarting anything.
- **Air-gapped friendly.** Talks only to the Kubernetes API and the node's local components.
- **Requeue jitter.** Each node adds a 0–119 s offset derived from its node name, so the pods don't all reconcile at the same second.

## Certificates managed

| Certificate | CA | Type |
|---|---|---|
| apiserver | ca | serving |
| apiserver-etcd-client | etcd-ca | client |
| apiserver-kubelet-client | ca | client |
| etcd-server | etcd-ca | serving |
| etcd-peer | etcd-ca | serving/client |
| etcd-healthcheck-client | etcd-ca | client |
| front-proxy-client | front-proxy-ca | client |
| admin.conf | ca | kubeconfig |
| controller-manager.conf | ca | kubeconfig |
| scheduler.conf | ca | kubeconfig |
| super-admin.conf | ca | kubeconfig |

CA certificates (`ca`, `etcd-ca`, `front-proxy-ca`) are deliberately excluded. They're valid for 10 years by default and need a separate rotation procedure.

## How it works

Each pod runs this loop for its own node:

```text
Reconcile()  ← CR created/updated, or RequeueAfter (checkIntervalHours + jitter)
  │
  ├─ Node in Critical phase? → stop, wait for manual clear
  │
  ├─ Detect: read certs from pkiDir / kubeconfigDir via crypto/x509
  │          classify each as OK / approaching (≤ thresholdDays) / expired
  │          write expiry info to status.nodes[<node>]
  │
  ├─ Nothing to renew → Idle, requeue
  │
  └─ Renew:
       1. Back up pki/ and kubeconfigs → record backupPath in status
       2. (dryRun → stop here)
       3. For each cert needing renewal:
            new key → x509 template mirroring the old cert → sign with the right CA → write
       4. Restart static pods: etcd → apiserver → controller-manager → scheduler
       5. Health-check all four components (with retries)
       6. Any failure → restore backup, restart, re-check
            rollback OK     → phase Failed (old certs back in place), retry next interval
            rollback failed → phase Critical, critical alert, no more retries
```

### Node phases

```text
Idle → Detecting → Renewing → Idle
                       │
                       └─ failure → RollingBack ─┬─ success → Failed   (retried next interval)
                                                 └─ failure → Critical (manual intervention)
```

## Configuration

All settings live in the `CertRotationConfig` spec.

| Field | Default | Description |
|---|---|---|
| `thresholdDays` | `30` | Renew when a cert has this many days or fewer left (1–365) |
| `checkIntervalHours` | `24` | How often each node re-checks (1–168) |
| `dryRun` | `false` | Detect and back up only; no writes or restarts |
| `backupDir` | `/var/lib/cert-rotator/backups` | Where backups are stored on the node |
| `pkiDir` | `/etc/kubernetes/pki` | kubeadm PKI directory |
| `kubeconfigDir` | `/etc/kubernetes` | Directory holding `admin.conf` and the other kubeconfigs |
| `manifestsDir` | `/etc/kubernetes/manifests` | Static pod manifests |
| `healthCheckTimeoutSeconds` | `30` | Timeout per health probe |
| `healthCheckMaxAttempts` | `10` | Health-check retries after a restart |
| `notifications.smtp.enabled` / `.secretRef` | `false` | SMTP notifications (see Limitations) |
| `notifications.slack.enabled` / `.secretRef` | `false` | Slack webhook notifications (see Limitations) |

## Installation

```bash
helm install cert-rotator ./helm/cert-rotator \
  --namespace cert-rotator --create-namespace
```

The chart uses the image `ktejeswar21/cert-rotator:0.4.0-app` by default; override it with `image.repository` and `image.tag`. Then apply a `CertRotationConfig` (see the example above), start with `dryRun: true`, and check `kubectl describe certrotationconfig default`.

## Limitations and roadmap

These are known gaps, listed so you know them before you run it:

- **No cross-node coordination yet.** Each node renews independently, offset only by a 0–2 minute jitter. On an HA cluster, more than one control-plane node may renew and restart its static pods at around the same time. *Planned:* a Kubernetes `Lease` so only one node renews at a time, with a health gate before the next one starts.
- **Rollback is per node.** A failure on one node doesn't roll back nodes that have already renewed successfully.
- **Notifications aren't fully wired.** `enabled` is read, but SMTP and Slack credentials from `secretRef` aren't loaded into the notifier yet.
- **`backupRetentionDays` isn't enforced yet.** Old backups aren't pruned automatically.
- **CA rotation is out of scope.**

## Building and testing

```bash
go build ./...
go test ./...
docker build -t <your-registry>/cert-rotator:<tag> .
```

## Package structure

```text
cert-rotator/
├── cmd/main.go              # entry point, controller-runtime manager setup
├── api/v1alpha1/            # CertRotationConfig CRD types + deepcopy
├── internal/controller/     # reconciler: detect → renew → health check → rollback, status patching
├── pkg/
│   ├── detector/            # cert expiry detection via crypto/x509
│   ├── generator/           # RSA key generation, x509 template builder
│   ├── signer/              # CA signing, routing each cert to the right CA
│   ├── backup/              # file-level cert backup and restore
│   ├── writer/              # PEM writer with correct file permissions
│   ├── kubeconfig/          # kubeconfig regeneration
│   ├── podrestart/          # static pod restarts via manifest annotation
│   ├── healthcheck/         # TCP + HTTPS probes for etcd and the control plane
│   ├── rollback/            # restore from backup and verify
│   ├── notifier/            # SMTP + Slack webhook notifications
│   └── logger/              # structured logging
├── config/config.go         # environment-based config helpers
├── state/state.go           # file-based state helpers (the controller keeps its state in the CR status)
└── helm/cert-rotator/       # Helm chart: CRD, DaemonSet, RBAC
```

## Requirements

- A kubeadm-provisioned cluster (standard PKI layout under `/etc/kubernetes`)
- Go 1.21+ to build from source
- Control-plane nodes that allow the DaemonSet's `hostPath` mounts

## License

Apache 2.0
