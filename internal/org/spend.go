package org

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/costexplorer"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/probelabs/miso/internal/deployment"
)

type spendScope struct{ Account, Project, Namespace string }

// SpendOptions selects a monthly billing report or a trailing usage estimate.
type SpendOptions struct {
	Month             string
	Assignments       []string
	Days              int
	Controller, Guard string
	Seats             []string
}

// Spend checks the operator's target account before issuing any report calls.
func Spend(ctx context.Context, p Profile, opts SpendOptions) (any, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if opts.Days != 0 {
		if opts.Month != "" || len(opts.Assignments) > 0 {
			return nil, errors.New("choose either --month or --days")
		}
		if err := validateUsage(opts.Days, opts.Controller, opts.Guard, opts.Seats); err != nil {
			return nil, err
		}
	} else {
		if opts.Controller != "" || opts.Guard != "" || len(opts.Seats) > 0 {
			return nil, errors.New("usage estimates require --days")
		}
		if opts.Month == "" {
			opts.Month = now.Format("2006-01")
		}
		if err := validateBilling(now, opts.Month, opts.Assignments); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(deployment.Region))
	if err != nil {
		return nil, fmt.Errorf("load AWS operator profile: %w", err)
	}
	cfg.BaseEndpoint = nil
	identity := sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = nil })
	if err := checkOperatorAccount(ctx, identity, p.Account); err != nil {
		return nil, err
	}
	prefix := p.prefix()
	scope := spendScope{Account: p.Account, Project: prefix + "-workstations", Namespace: strings.ToUpper(prefix[:1]) + prefix[1:] + "/Workstations"}
	if opts.Days != 0 {
		cw := cloudwatch.NewFromConfig(cfg, func(o *cloudwatch.Options) { o.BaseEndpoint = nil })
		ec := ec2.NewFromConfig(cfg, func(o *ec2.Options) { o.BaseEndpoint = nil })
		return usageSpend(ctx, cw, ec, scope, now, opts.Days, opts.Controller, opts.Guard, opts.Seats)
	}
	ce := costexplorer.NewFromConfig(cfg, func(o *costexplorer.Options) { o.Region = "us-east-1"; o.BaseEndpoint = nil })
	return billingSpend(ctx, ce, scope, now, opts.Month, opts.Assignments)
}
