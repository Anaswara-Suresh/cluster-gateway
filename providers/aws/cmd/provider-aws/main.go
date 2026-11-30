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

// provider-aws is the AWS cluster credential plugin of cluster-gateway.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/server"
	"github.com/oam-dev/cluster-gateway/providers/aws/pkg/provider"
)

const (
	providerName = "aws"
	readyTimeout = 5 * time.Second
)

func main() {
	opts := server.NewOptions()
	opts.Audience = credentialplugin.Audience(providerName)
	configFile := "/etc/provider-aws/config.yaml"

	cmd := &cobra.Command{
		Use:          "provider-aws",
		Short:        "The AWS cluster credential plugin: access to EKS clusters through IAM roles.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			allowlist := provider.FileAllowlist(configFile)
			list, err := allowlist()
			if err != nil {
				return fmt.Errorf("cannot read --config %s: %w", configFile, err)
			}
			if len(list.AllowedRoles) == 0 {
				klog.Warning("allowedRoles is empty: every role will be refused")
			}
			cloud, err := provider.NewAWSCloud(cmd.Context())
			if err != nil {
				return fmt.Errorf("cannot load the AWS configuration: %w", err)
			}
			// Ready only when the pod's cloud identity can be used.
			opts.ReadyCheck = func(ctx context.Context) error {
				ctx, cancel := context.WithTimeout(ctx, readyTimeout)
				defer cancel()
				return cloud.Ready(ctx)
			}
			p := provider.New(cloud, allowlist)
			return server.New(opts, p, p).Run(cmd.Context())
		},
	}
	opts.AddFlags(cmd.Flags())
	cmd.Flags().StringVar(&configFile, "config", configFile,
		"the mounted YAML file with the allowlist (allowedRoles: a list of role ARNs; "+
			"{cluster} stands for the requesting cluster's name; empty refuses every role)")

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := cmd.ExecuteContext(ctx); err != nil {
		klog.Errorf("provider-aws failed: %v", err)
		os.Exit(1)
	}
}
