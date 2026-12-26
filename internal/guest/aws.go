package guest

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/smithy-go"
	"github.com/probelabs/miso/internal/deployment"
	"github.com/probelabs/miso/internal/hostaws"
)

func guestProxy(c Config, proxy string) (*url.URL, error) {
	if proxy == "" {
		return nil, nil
	}
	n := strings.LastIndexByte(c.ListenIP, '.')
	if n <= 0 || proxy != "http://"+c.ListenIP[:n]+".52:3128" {
		return nil, errors.New("unrecognized egress proxy")
	}
	return url.Parse(proxy)
}

func stopAWS(c Config) outcome {
	proxy, err := guestProxy(c, os.Getenv("HTTPS_PROXY"))
	if err != nil || c.Region != deployment.Region {
		return rejected
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return hibernate(ctx, hostaws.Config(proxy), c.InstanceID)
}

func hibernate(ctx context.Context, cfg aws.Config, id string) outcome {
	// A lost response may still have committed. Never issue a second stop.
	client := ec2.NewFromConfig(cfg, func(o *ec2.Options) { o.RetryMaxAttempts = 1 })
	_, err := client.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{id}, Hibernate: aws.Bool(true)})
	if err == nil {
		return accepted
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "UnauthorizedOperation", "InvalidParameterValue", "InvalidParameterCombination", "OperationNotPermitted", "AccessDenied":
			return rejected
		}
	}
	return ambiguous
}
