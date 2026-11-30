# provider-gcp (placeholder)

The GCP cluster credential plugin: access to a GKE cluster through the
provider's workload identity. See `../README.md` for the contract.

**State: skeleton.** Config, allowlist, order of checks, error mapping and
flags are real and tested. The cloud calls are not implemented: they answer
503 with `provider "gcp" is a placeholder: minting is not implemented yet`,
so a SpokeCluster reports `ProviderUnavailable` with that message. The pod
reports ready, so the flow can be exercised up to the cloud call. This module
has no Google SDK dependency yet.

## Config (`provider-config`, schema in `template.cue`)

| Key | Required | Meaning |
|---|---|---|
| `projectId` | yes | The project of the cluster. |
| `location` | yes | The region or the zone of the cluster, for example `us-central1` or `us-central1-a`. |
| `clusterName` | yes | The name of the GKE cluster. |
| `serviceAccountEmail` | no | The Google service account to impersonate. Default: the provider's own identity. |

An unknown key is an error.

## Allowlist (`--config`, default `/etc/provider-gcp/config.yaml`)

```yaml
allowedClusters:
  - my-project/us-central1/gke-{cluster}
allowedServiceAccounts:
  - vela-{cluster}@my-project.iam.gserviceaccount.com
```

- `allowedClusters`: entries are `<projectId>/<location>/<clusterName>`. It
  applies to every request. Empty refuses every cluster.
- `allowedServiceAccounts`: the service accounts that may be impersonated. It
  applies only when the config has `serviceAccountEmail`, and then the
  cluster must be on `allowedClusters` as well. Empty refuses every
  impersonation.

In both lists `{cluster}` stands for the name of the requesting cluster. The
match is exact, with no wildcards. The file is strict YAML and is read on
every request.

## Flags

The shared flags of `pkg/credentialplugin/server`, plus `--config`.
`--audience` defaults to
`cluster-gateway.cluster.core.oam.dev/credential-plugin/gcp`.

## What the real implementation has to do

Implement `Cloud` in `pkg/provider` with the Google SDK and use it in
`cmd/provider-gcp/main.go` in place of `NewPlaceholderCloud()`.

1. **Identity.** Use the pod's workload identity (GKE Workload Identity, or
   Workload Identity Federation outside GKE). `Ready` fails until that
   identity can get a token.
2. **Impersonation**, only when the config has `serviceAccountEmail`.
   Exchange the pod's identity for a token of that service account with the
   IAM Credentials API. The pod's identity needs the Service Account Token
   Creator role on it.
3. **Cluster info.** Call the GKE "get cluster" API for `projectId` /
   `location` / `clusterName` and return the endpoint and the decoded cluster
   CA certificate.
4. **Credential.** Return the OAuth access token of the identity from step 1
   or 2 and the expiry Google gave for it. The identity needs a role that
   lets it use the cluster, or a Kubernetes RBAC binding.
5. **Errors.** Denied when Google refuses the identity or the impersonation,
   InvalidConfig when the cluster does not exist, Unavailable when Google
   cannot be reached.

**The expiry rule:** never report an expiry later than the moment the
credential really stops working. cluster-gateway uses a credential until 30
seconds before the expiry it was told. A token taken from a cache has less
than its full life left: report what is left. `Provider.Mint` already refuses
a token with no expiry.

## Build

```
docker build -f providers/gcp/Dockerfile -t provider-gcp .   # from the repository root
```
