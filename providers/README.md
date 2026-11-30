# Cluster credential plugins (providers)

A provider is a separate pod that gives cluster-gateway access to the clusters
of one cloud. cluster-gateway has no code for a cloud: for a cluster Secret of
the type `Provider` it looks up the provider by name, calls it over HTTPS and
keeps the answer in memory. The contract is in `pkg/credentialplugin`.

| Directory | State |
|---|---|
| `aws` | Works. The worked example below. |
| `azure` | Skeleton. Everything but the cloud calls is real; the cloud calls answer 503. |
| `gcp` | Skeleton. Same. |
| `../cmd/test-credential-plugin` | For tests only. Needs no cloud. |

Each provider is its own Go module with a `replace` to the parent module, so
that a cloud SDK never enters the `go.mod` of cluster-gateway. Each image is
built with the repository root as the build context.

## Writing a provider

### 1. Implement two interfaces

From `pkg/credentialplugin/server`:

```go
type Minter interface {
    Mint(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.Credential, error)
}

// Optional. Without it the provider has no clusterInfo capability, and every
// cluster Secret must hold endpoint and ca.crt.
type ClusterInfoProvider interface {
    ClusterInfo(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.ClusterInfo, error)
}
```

- `req.Cluster` is the name of the cluster Secret. `req.Config` is its
  `provider-config`, unchanged. `req.Endpoint` is the endpoint cluster-gateway
  will use (credential call only).
- Do not authorize on `req.TriggeredBy`. The credential is shared by every
  caller of the cluster. It is for the audit log.
- A credential is a bearer token, or a client certificate and key, with an
  expiry. Always give an expiry. A credential with none is asked for again
  every 10 minutes and used for at most 5 minutes after a failed refresh.
- Do not answer with a redirect. cluster-gateway does not follow one, and
  reports the provider as unavailable.
- A cluster of the `Provider` type must have a fixed endpoint (endpoint type
  `Const`). cluster-gateway refuses the cluster-proxy tunnel for it, because
  that path does not verify the server certificate.
- Return a `*credentialplugin.Error` to choose the answer. Any other error is
  answered with a 500 and no detail, so that an unexpected error cannot leak
  a secret.

| Constructor | Status | cluster-gateway reports |
|---|---|---|
| `NewInvalidConfigError` | 400 | `ConfigInvalid` |
| `NewDeniedError` | 403 | `AccessDenied` |
| `NewNotSupportedError` | 404 | `ConfigInvalid` (cluster-info), `ProviderIncompatible` (credential) |
| `NewUnavailableError` | 503 | `ProviderUnavailable` |

The message goes into a condition on the SpokeCluster. Never put a
credential in it.

### 2. Check in this order

Every call: the config, then the allowlist, then the cloud.

1. **Config.** `credentialplugin.DecodeConfig` into your config struct (it
   refuses an unknown key), then validate every field. The provider's check
   is the one that decides; the schema in the registration is a copy.
2. **Allowlist.** It is the control that stops the Secret of one cluster from
   reaching the identity of another, because anybody who can write a cluster
   Secret can name any config. It lives in the provider's own mounted config,
   never in the Secret, and is empty by default, which refuses everything.
   `pkg/credentialplugin/allowlist` has the two shared pieces: `LoadFile`
   (strict YAML, read on every request) and `Match` (exact match, with
   `{cluster}` standing for the requesting cluster's name; no wildcards).
   Every config field that chooses an identity, an account, a tenant or an
   impersonation target needs a list of its own, and an empty list must
   refuse it. Allowing the cluster is not enough: the config is written by
   whoever writes the SpokeCluster.

   | Provider | Allowlist keys |
   |---|---|
   | `aws` | `allowedRoles` (covers `roleArn`) |
   | `azure` | `allowedClusters`, `allowedClientIds` (covers `clientId`), `allowedTenantIds` (covers `tenantId`) |
   | `gcp` | `allowedClusters`, `allowedServiceAccounts` (covers `serviceAccountEmail`) |
3. **Cloud.** Keep the cloud calls behind a small interface, so that the two
   steps above have unit tests with a fake.

### 3. The expiry rule

Never report an expiry later than the moment the credential really stops
working. cluster-gateway asks again at 80% of the reported life and, when
that fails, keeps using the credential until 30 seconds before the reported
expiry, asking again after a short back-off. The exception is a 403: the
credential is dropped at once. A credential that dies earlier than reported gives 401s on the spoke
that nothing repairs until the next refresh.

This is not always the expiry printed on the token. An EKS token is a
presigned STS request: it works for 15 minutes, but only while the session
that signed it is alive. Signed with a cached session that was 11 minutes
old, it died 4 minutes later. The AWS provider therefore signs every token
with a session of its own and reports 14 minutes.

### 4. Use the server helper

`server.New(opts, minter, clusterInfo).Run(ctx)` serves the contract. It owns
TLS from mounted files, the caller check and the error mapping.

| Flag | Meaning |
|---|---|
| `--bind-address` | Default `:8443`. `/healthz` and `/readyz` are on the same port, over HTTPS. |
| `--tls-cert-file`, `--tls-private-key-file` | Default `/etc/credential-plugin/tls/tls.crt` and `tls.key`. Read on every handshake. |
| `--audience` | The audience a caller's token must carry. Set the default to `credentialplugin.Audience("<name>")`, which is `cluster-gateway.cluster.core.oam.dev/credential-plugin/<name>`. |
| `--allowed-caller` | The ServiceAccount cluster-gateway runs as: `system:serviceaccount:<namespace>:<name>` or `<namespace>/<name>`. Repeatable. With none, every call is refused. |
| `--kubeconfig` | Only for running outside a cluster. |

The providers here add `--config`, the mounted allowlist file.

Every call is checked with TokenReview: the token must be valid for the
audience, and its user must be an allowed caller. That is the only Kubernetes
access a provider needs (`system:auth-delegator`). A provider keeps no state
and needs no leader election.

Set `opts.ReadyCheck` to a check of the cloud identity. A pod that started
before its identity took effect must show as not ready. Give the readiness
probe a timeout longer than the check's own.

### 5. Ship `template.cue`

`template.cue` in the provider's directory holds `#ProviderConfig`, the
schema of the config. `charts/cluster-gateway/files/<name>.cue` is a checked
copy of it: a chart cannot load a file from outside its directory, so the copy
is kept by hand and `TestChartSchemasAreCopies` (in
`pkg/credentialplugin/plugintest`) fails when the two differ. After a change
run `cp providers/<name>/template.cue charts/cluster-gateway/files/<name>.cue`.
The chart puts that copy into the registration, and the
KubeVela admission webhook checks a SpokeCluster against it. Keep it in step
with the Go validation: `plugintest.CompareTemplate` in a unit test fails
when the two name different fields or disagree on which are optional. It
does not compare the patterns.

### 6. Register

One ConfigMap in the namespace cluster-gateway reads Secrets from
(`--secret-namespace`). `charts/cluster-gateway` renders it, with the
provider's Deployment, certificate and allowlist, when `providers.<name>.enabled`
is set. A provider that is not in that chart ships its own chart and
registration. Exactly one ConfigMap may claim
a name: with none, or with two, cluster-gateway refuses the cluster.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: cluster-credential-plugin-aws
  namespace: vela-system
  labels:
    cluster.core.oam.dev/cluster-credential-plugin: aws   # the provider name
data:
  endpoint: https://provider-aws.vela-system.svc:8443
  ca.crt: |                       # the CA of the serving certificate
    -----BEGIN CERTIFICATE-----
  protocolVersions: v1alpha1
  capabilities: credential,clusterInfo
  template.cue: |                 # a copy of providers/aws/template.cue
    #ProviderConfig: { ... }
```

A cluster then names the provider in its Secret:

```yaml
metadata:
  labels:
    cluster.core.oam.dev/cluster-credential-type: Provider
stringData:
  provider: aws
  provider-config: '{"clusterName":"...","region":"...","roleArn":"...","externalId":"..."}'
```

cluster-gateway needs the `ClusterCredentialPlugins` feature gate.

## The worked example: `aws`

| Step | Where |
|---|---|
| Config: `clusterName`, `region`, `roleArn`, `externalId`, all required | `aws/pkg/provider/config.go`, `aws/template.cue` |
| Allowlist: `allowedRoles`, role ARNs, `{cluster}` allowed | `aws/pkg/provider/config.go` |
| Order of checks, the reported expiry | `aws/pkg/provider/provider.go` |
| The `Cloud` interface and its AWS implementation: the pod's identity (Pod Identity or IRSA), AssumeRole with the external ID, `eks:DescribeCluster`, the presigned STS token, readiness, AWS errors mapped to the contract's | `aws/pkg/provider/cloud.go`, `token.go` |
| Flags and wiring | `aws/cmd/provider-aws/main.go` |
| Tests with a fake cloud, a fake EKS and a fake presigner | `aws/pkg/provider/provider_test.go` |

## The skeletons: `azure` and `gcp`

They have the same files. Config, allowlist, order of checks, error mapping,
flags and tests are real. `PlaceholderCloud` is the only stand-in: `Ready`
succeeds, and the two cloud calls answer 503, so a SpokeCluster that names
the provider reports `ProviderUnavailable` with a message that says so. To
finish one, implement its `Cloud` interface with the cloud's SDK and use it
in `main.go`. The doc comment on `Cloud` and the provider's README list what
it has to do.
