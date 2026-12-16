package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"sentra/internal/scan"
)

func runRemediation(ctx context.Context, command string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options scan.AdvisoryOptions
	var selected, planPath string
	if command == "remediation-plan" {
		flags.StringVar(&options.Path, "db", "", "snapshot for dependency upgrade candidates")
		flags.StringVar(&options.ReleasePolicy, "db-release-policy", "", "trust policy for the advisory snapshot")
	} else {
		flags.StringVar(&planPath, "plan", "", "reviewed Sentra remediation plan")
		flags.StringVar(&selected, "file", "", "one project-relative file selected for a guarded edit")
	}
	if err := flags.Parse(args); err != nil {
		return fleetFlagExit(err)
	}
	if flags.NArg() != 1 || (command == "remediation-apply" && (selected == "" || planPath == "")) ||
		(options.ReleasePolicy != "" && options.Path == "") {
		fmt.Fprintln(stderr, "Expected a project directory. Applying a plan also requires --plan and --file.")
		return 2
	}
	var err error
	if command == "remediation-plan" {
		var plan scan.RemediationPlan
		plan, err = scan.PlanRemediation(ctx, flags.Arg(0), options)
		if err == nil {
			err = writeFleetJSON(stdout, plan)
		}
	} else {
		var plan scan.RemediationPlan
		plan, err = scan.ReadRemediationPlan(planPath)
		if err == nil {
			err = scan.ApplyRemediation(ctx, flags.Arg(0), selected, plan)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}

func runNPMProposal(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var options scan.NPMProposalOptions
	flags := flag.NewFlagSet("sentra remediation-npm", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Package, "package", "", "direct dependency to update")
	flags.StringVar(&options.NPM, "npm", "npm", "trusted npm executable")
	flags.StringVar(&options.Cache, "cache", "", "existing npm cache for offline resolution")
	flags.StringVar(&options.Output, "output", "", "new directory for proposed manifest and lockfile")
	flags.StringVar(&options.Advisory.Path, "db", "", "local advisory snapshot")
	flags.StringVar(&options.Advisory.ReleasePolicy, "db-release-policy", "", "trust policy for the advisory snapshot")
	if err := flags.Parse(args); err != nil {
		return fleetFlagExit(err)
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "Expected one project directory.")
		return 2
	}
	options.Project = flags.Arg(0)
	candidate, err := scan.GenerateNPMProposal(ctx, options)
	if err == nil {
		err = writeFleetJSON(stdout, candidate)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}
