# Test credential plugin

Manifests that install `cmd/test-credential-plugin` next to cluster-gateway, so
that the `Provider` credential type can be tested without a cloud. For tests
only: none of this belongs in a release chart.

All objects use the namespace `vela-system`. Change it to the namespace
cluster-gateway reads Secrets from (`--secret-namespace`). The registration
ConfigMap must be in that namespace.

1. Build and load the image (build context is the repository root):
   `docker build -f cmd/test-credential-plugin/Dockerfile -t test-credential-plugin:dev .`
2. Create the serving certificate. See the comment in `serving-cert.yaml`.
   Put the same CA in `registration.yaml` under `ca.crt`.
3. In `deployment.yaml`, set `--allowed-caller` to the ServiceAccount that
   cluster-gateway runs as, and `--allowed-clusters` to the cluster names.
4. `kubectl apply -f e2e/testprovider/`
5. Turn on the gate on cluster-gateway: `--feature-gates=ClusterCredentialPlugins=true`.
   It also needs `list` on ConfigMaps in the secret namespace and
   `create` on `serviceaccounts/token` for its own ServiceAccount.
6. Fill in and apply a cluster Secret like `example-cluster-secret.yaml`.
