# provider-azure (placeholder)

The Azure cluster credential plugin: access to an AKS cluster through the
provider's workload identity. See `../README.md` for the contract.

**State: skeleton.** Config, allowlist, order of checks, error mapping and
flags are real and tested. The cloud calls are not implemented: they answer
503 with `provider "azure" is a placeholder: minting is not implemented yet`,
so a SpokeCluster reports `ProviderUnavailable` with that message. The pod
reports ready, so the flow can be exercised up to the cloud call. This module
has no Azure SDK dependency yet.

## Config (`provider-config`, schema in `template.cue`)

| Key | Required | Meaning |
|---|---|---|
| `subscriptionId` | yes | The subscription of the cluster. A GUID. |
| `resourceGroup` | yes | The resource group of the cluster. |
| `clusterName` | yes | The name of the AKS cluster. |
| `tenantId` | no | The Entra ID tenant. A GUID. Default: the tenant of the provider's identity. |
| `clientId` | no | The client ID of the user-assigned managed identity, or workload identity, to act as. A GUID. Default: the provider's own identity. |

An unknown key is an error.

## Allowlist (`--config`, default `/etc/provider-azure/config.yaml`)

```yaml
allowedClusters:
  - 11111111-2222-3333-4444-555555555555/rg-{cluster}/aks-{cluster}
allowedClientIds:
  - aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
allowedTenantIds:
  - 99999999-8888-7777-6666-555555555555
```

| Key | Applies | Empty list |
|---|---|---|
| `allowedClusters` | To every request. Entries are `<subscriptionId>/<resourceGroup>/<clusterName>`. | Refuses every cluster. |
| `allowedClientIds` | Only when the config sets `clientId`. | Refuses every config that sets `clientId`. |
| `allowedTenantIds` | Only when the config sets `tenantId`. | Refuses every config that sets `tenantId`. |

- The cluster must be on `allowedClusters` in every case. A config that sets
  `clientId` or `tenantId` must also have that value on its list. A config
  that sets neither is checked against `allowedClusters` only, and runs as
  the provider's own identity in its own tenant.
- Why the two extra lists: whoever can write a SpokeCluster or a cluster
  Secret chooses the config. Without them that person could name another
  team's managed identity, or another tenant.
- In every list `{cluster}` stands for the name of the requesting cluster.
- An entry must match in full: no wildcards, no prefixes. The match ignores
  case in all three lists, as Azure does for GUIDs, resource group names and
  resource names.
- A refusal is a 403 that names what was refused: the AKS cluster, `clientId`
  or `tenantId`.
- The file is strict YAML: an unknown key is an error. It is read on every
  request.

## Flags

The shared flags of `pkg/credentialplugin/server`, plus `--config`.
`--audience` defaults to
`cluster-gateway.cluster.core.oam.dev/credential-plugin/azure`.

## What the real implementation has to do

Implement `Cloud` in `pkg/provider` with the Azure SDK and use it in
`cmd/provider-azure/main.go` in place of `NewPlaceholderCloud()`.

1. **Identity.** Use the pod's workload identity (the federated token that
   Azure Workload Identity mounts), as `clientId` when the config has one, in
   `tenantId` when the config has one. `Ready` fails until that identity can
   get a token. The provider has already checked both against its
   allowlist: use them only as they arrive in the config, with no fallback
   to another identity or tenant.
2. **Cluster info.** Call the AKS "get managed cluster" API for
   `subscriptionId` / `resourceGroup` / `clusterName` and return the API
   server endpoint and the cluster CA. The CA is in the cluster's kubeconfig
   (the list cluster user credentials call).
3. **Credential.** Get an Entra ID access token for the AKS server
   application and return it with the expiry Entra ID gave for it. The
   cluster must use Entra ID authentication, and the identity needs an Azure
   RBAC role, or a Kubernetes RBAC binding, on the cluster.
4. **Errors.** Denied when Azure refuses the identity, InvalidConfig when the
   cluster does not exist, Unavailable when Azure cannot be reached.

**The expiry rule:** never report an expiry later than the moment the
credential really stops working. cluster-gateway uses a credential until 30
seconds before the expiry it was told. `Provider.Mint` already refuses a
token with no expiry.

## Build

```
docker build -f providers/azure/Dockerfile -t provider-azure .   # from the repository root
```
