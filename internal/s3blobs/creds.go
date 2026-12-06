package s3blobs

// Credentials and the default region come from the AWS SDK's own
// configuration loader (config.LoadDefaultConfig), so the store finds them
// as every AWS tool does: the environment, shared config and credentials
// files (static keys, SSO, role_arn, credential_process), a web identity
// (EKS IRSA), the ECS task role or EKS Pod Identity, and the EC2 instance
// role. Only the S3 calls themselves are this package's (client.go).

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
)

// loadConfig loads the credentials, and the region unless region is
// given.
func loadConfig(ctx context.Context, region string) (aws.CredentialsProvider, string, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, "", err
	}
	return cfg.Credentials, cfg.Region, nil
}

// dnsSuffix is the domain of AWS endpoints in a region's partition.
func dnsSuffix(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "amazonaws.com.cn"
	}
	return "amazonaws.com"
}
