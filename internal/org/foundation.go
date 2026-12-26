package org

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	cf "github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	templates "github.com/probelabs/miso/infra/aws"
	"github.com/probelabs/miso/internal/deployment"
)

const foundationSuffix = "foundation-miso"

type foundationPlan struct {
	Account  string `json:"account"`
	Region   string `json:"region"`
	Stack    string `json:"stack"`
	Zone     string `json:"zone"`
	Team     string `json:"team_cidr"`
	Template string `json:"template_sha256"`
	Action   string `json:"action"`
}

func plan(p Profile, zone string) (foundationPlan, string, error) {
	if err := p.validate(); err != nil {
		return foundationPlan{}, "", err
	}
	if zone == "" {
		zone = deployment.Region + "a"
	}
	if !regexp.MustCompile("^" + deployment.Region + "[abc]$").MatchString(zone) {
		return foundationPlan{}, "", errors.New("expected us-east-2a, us-east-2b or us-east-2c")
	}
	f := foundationPlan{
		Account: p.Account, Region: deployment.Region, Stack: p.prefix() + "-workstations-" + foundationSuffix, Zone: zone, Team: p.Team,
		Template: fmt.Sprintf("%x", sha256.Sum256([]byte(templates.Foundation))),
		Action:   "Create the shared VPC, subnets, NAT gateway, public IPv4, routes, S3 endpoint and artifact bucket. AWS charges apply. No controller or workstations.",
	}
	raw, err := json.Marshal(f)
	return f, fmt.Sprintf("%x", sha256.Sum256(raw)), err
}

// Foundation performs no credential lookup for an offline plan or a stale approval.
func Foundation(ctx context.Context, p Profile, action, zone, approval string) (any, error) {
	f, sum, err := plan(p, zone)
	if err != nil {
		return nil, err
	}
	switch action {
	case "plan":
		if p.existingFleet() {
			return nil, errors.New("existing fleet profiles cannot plan a new foundation. Use miso org status")
		}
		return struct {
			foundationPlan
			Approval string `json:"approval_sha256"`
		}{f, sum}, nil
	case "deploy":
		if p.existingFleet() {
			return nil, errors.New("existing fleet profiles cannot create a new foundation")
		}
		if approval != sum {
			return nil, errors.New("approval does not match this foundation plan. Review miso org plan again")
		}
	case "status":
	default:
		return nil, errors.New("unknown AWS operation")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(f.Region))
	if err != nil {
		return nil, fmt.Errorf("load AWS operator profile: %w", err)
	}
	// Keep normal profile and SSO credentials. Do not inherit service endpoint overrides.
	cfg.BaseEndpoint = nil
	identity := sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = nil })
	stacks := cf.NewFromConfig(cfg, func(o *cf.Options) { o.BaseEndpoint = nil })
	return execute(ctx, identity, stacks, f, action, sum)
}

func checkOperatorAccount(ctx context.Context, identity *sts.Client, account string) error {
	caller, err := identity.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return fmt.Errorf("check AWS operator identity: %w", err)
	}
	if aws.ToString(caller.Account) != account {
		return errors.New("AWS account differs from the operator profile")
	}
	return nil
}

func execute(ctx context.Context, identity *sts.Client, stacks *cf.Client, f foundationPlan, action, sum string) (any, error) {
	if err := checkOperatorAccount(ctx, identity, f.Account); err != nil {
		return nil, err
	}
	if action == "status" {
		result := map[string]string{}
		prefix := strings.TrimSuffix(f.Stack, foundationSuffix)
		for _, suffix := range []string{foundationSuffix, "builder", "trial", "perimeter-miso", "team-network", "team-roles", "controller-team", "team-worker"} {
			name := prefix + suffix
			out, err := stacks.DescribeStacks(ctx, &cf.DescribeStacksInput{StackName: aws.String(name)})
			if err != nil {
				var e smithy.APIError
				if errors.As(err, &e) && e.ErrorCode() == "ValidationError" && strings.Contains(e.ErrorMessage(), "does not exist") {
					result[name] = "ABSENT"
					continue
				}
				return nil, fmt.Errorf("read %s: %w", name, err)
			}
			if len(out.Stacks) != 1 || aws.ToString(out.Stacks[0].StackName) != name {
				return nil, fmt.Errorf("unexpected CloudFormation response for %s", name)
			}
			stack := out.Stacks[0]
			result[name] = string(stack.StackStatus)
			for _, param := range stack.Parameters {
				key, val := aws.ToString(param.ParameterKey), aws.ToString(param.ParameterValue)
				if (key == "Install" || key == "Bootstrap" || key == "OperatorDiagnostics") && val == "open" {
					result[name] += " (" + key + " open)"
				}
				if name == f.Stack && key == "NetworkPrefix" && val+".0/24" != f.Team {
					result[name] += " (network differs from profile)"
				}
			}
		}
		return result, nil
	}
	if action != "deploy" {
		return nil, errors.New("expected a deployment")
	}
	out, err := stacks.CreateStack(ctx, &cf.CreateStackInput{
		StackName: aws.String(f.Stack), TemplateBody: aws.String(templates.Foundation),
		ClientRequestToken: aws.String("miso-" + sum), EnableTerminationProtection: aws.Bool(true),
		Parameters: []types.Parameter{
			{ParameterKey: aws.String("Zone"), ParameterValue: aws.String(f.Zone)},
			{ParameterKey: aws.String("NetworkPrefix"), ParameterValue: aws.String(strings.TrimSuffix(f.Team, ".0/24"))},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("create foundation (check miso org status before retrying): %w", err)
	}
	return map[string]string{"requested_stack": aws.ToString(out.StackId), "next": "Run miso org status and wait for CREATE_COMPLETE before continuing."}, nil
}
