// Package hostaws restricts provisioned services to their own EC2 instance role.
package hostaws

import (
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/probelabs/miso/internal/deployment"
)

// Config never consults developer profiles, ambient endpoints or proxy variables.
// Instance metadata always goes directly to IMDSv2, even behind a guest guard.
func Config(egress *url.URL) aws.Config {
	metadata := imds.New(imds.Options{
		Endpoint: "http://169.254.169.254", EnableFallback: aws.FalseTernary, ClientEnableState: imds.ClientEnabled,
		HTTPClient: client(nil, 4*time.Second),
	})
	role := ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = metadata })
	return aws.Config{Region: deployment.Region, Credentials: aws.NewCredentialsCache(role), HTTPClient: client(egress, 15*time.Second)}
}

func client(proxy *url.URL, timeout time.Duration) *http.Client {
	t := &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, IdleConnTimeout: 90 * time.Second}
	if proxy != nil {
		t.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{Transport: t, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
