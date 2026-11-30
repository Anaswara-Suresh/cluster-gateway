/*
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// test-credential-plugin is a cluster credential plugin for tests. Its
// config holds an endpoint, a CA and a token, and it returns them with a
// short expiry. It must never be part of a release.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/server"
)

func main() {
	opts := server.NewOptions()
	ttl := 2 * time.Minute
	allowedClusters := ""

	cmd := &cobra.Command{
		Use:          "test-credential-plugin",
		Short:        "A cluster credential plugin for tests. It needs no cloud.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			provider := newTestProvider(ttl, allowedClusters)
			if len(provider.allowedClusters) == 0 {
				klog.Warning("--allowed-clusters is empty: every cluster will be refused")
			}
			return server.New(opts, provider, provider).Run(cmd.Context())
		},
	}
	opts.AddFlags(cmd.Flags())
	cmd.Flags().DurationVar(&ttl, "ttl", ttl, "the life of a credential this provider returns")
	cmd.Flags().StringVar(&allowedClusters, "allowed-clusters", allowedClusters,
		"comma list of the cluster names this provider serves; empty refuses every cluster")

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := cmd.ExecuteContext(ctx); err != nil {
		klog.Errorf("test-credential-plugin failed: %v", err)
		os.Exit(1)
	}
}
