package controller

import (
	"context"
	"errors"

	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type Cloud interface {
	State(context.Context, Seat) (string, error)
	Start(context.Context, Seat) error
}
type EC2 struct{ Client *ec2.Client }

func matches(i types.Instance, s Seat) bool {
	tags := map[string]string{}
	for _, t := range i.Tags {
		tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return aws.ToString(i.InstanceId) == s.Instance && aws.ToString(i.PrivateIpAddress) == s.IP &&
		string(i.InstanceType) == sizes[s.Size] && i.PublicIpAddress == nil && len(i.NetworkInterfaces) == 1 &&
		i.NetworkInterfaces[0].Association == nil && len(i.NetworkInterfaces[0].Ipv6Addresses) == 0 &&
		len(i.NetworkInterfaces[0].PrivateIpAddresses) == 1 &&
		i.HibernationOptions != nil && aws.ToBool(i.HibernationOptions.Configured) &&
		i.MetadataOptions != nil && i.MetadataOptions.HttpTokens == types.HttpTokensStateRequired &&
		tags[deployment.TagPrefix+"Workstation"] == "managed" && tags[deployment.TagPrefix+"Slot"] == s.Slot && tags[deployment.TagPrefix+"Owner"] == s.Owner && tags[deployment.TagPrefix+"Generation"] == s.Generation
}
func (e EC2) State(ctx context.Context, s Seat) (string, error) {
	r, err := e.Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{s.Instance}})
	if err != nil {
		return "", err
	}
	if len(r.Reservations) == 1 && aws.ToString(r.Reservations[0].OwnerId) == deployment.Account && len(r.Reservations[0].Instances) == 1 {
		i := r.Reservations[0].Instances[0]
		if i.State != nil && matches(i, s) {
			return string(i.State.Name), nil
		}
	}
	return "", errors.New("unexpected instance identity")
}
func (e EC2) Start(ctx context.Context, s Seat) error {
	_, err := e.Client.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{s.Instance}}, func(o *ec2.Options) { o.RetryMaxAttempts = 1 })
	return err
}
