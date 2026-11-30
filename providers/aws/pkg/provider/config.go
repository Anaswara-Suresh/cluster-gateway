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

// Package provider is the AWS cluster credential plugin: it gives access to
// an EKS cluster with roles the user created.
package provider

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/allowlist"
)

// Config is the provider-config of an EKS cluster. All fields are required.
type Config struct {
	// ClusterName is the name of the EKS cluster.
	ClusterName string `json:"clusterName"`
	// Region is the AWS region of the cluster.
	Region string `json:"region"`
	// RoleARN is the spoke role to assume.
	RoleARN string `json:"roleArn"`
	// ExternalID is the external ID the spoke role's trust policy requires.
	ExternalID string `json:"externalId"`
}

var (
	roleARNPattern = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)
	regionPattern  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
	// clusterNamePattern is the EKS rule for a cluster name.
	clusterNamePattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{0,99}$`)
)

// ParseConfig decodes and validates a provider-config. It mirrors the
// #ProviderConfig definition in template.cue.
func ParseConfig(raw []byte) (*Config, error) {
	cfg := &Config{}
	if err := credentialplugin.DecodeConfig(raw, cfg); err != nil {
		return nil, fmt.Errorf("config is not valid: %v", err)
	}
	var problems []string
	if !clusterNamePattern.MatchString(cfg.ClusterName) {
		problems = append(problems, "clusterName must be an EKS cluster name")
	}
	if !regionPattern.MatchString(cfg.Region) {
		problems = append(problems, "region must be an AWS region, for example us-west-2")
	}
	if !roleARNPattern.MatchString(cfg.RoleARN) {
		problems = append(problems, "roleArn must be an IAM role ARN")
	}
	if cfg.ExternalID == "" {
		problems = append(problems, "externalId is required")
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("config is not valid: %s", strings.Join(problems, "; "))
	}
	return cfg, nil
}

// Allowlist is the provider's own config. It is mounted from a ConfigMap and
// is never part of a cluster Secret.
type Allowlist struct {
	// AllowedRoles are the roles this provider may assume. An entry is an
	// exact role ARN, or holds the placeholder {cluster}, which stands for
	// the name of the requesting cluster. Empty refuses every role.
	AllowedRoles []string `json:"allowedRoles"`
}

// Allows reports whether the cluster may use the role.
func (a *Allowlist) Allows(cluster, roleARN string) bool {
	return a != nil && allowlist.Match(a.AllowedRoles, cluster, roleARN)
}

// AllowlistSource returns the current allowlist.
type AllowlistSource func() (*Allowlist, error)

// FileAllowlist reads the allowlist from a mounted YAML file on every call,
// so that a change to the ConfigMap needs no restart.
func FileAllowlist(path string) AllowlistSource {
	return func() (*Allowlist, error) {
		list := &Allowlist{}
		if err := allowlist.LoadFile(path, list); err != nil {
			return nil, err
		}
		return list, nil
	}
}
