package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"sentra/internal/runtimeobs"
	"sentra/internal/scan"
)

func runFleet(ctx context.Context, command string, args []string, stdout, stderr io.Writer) int {
	var err error
	var partial bool
	switch command {
	case "library-inventory":
		if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
			fmt.Fprintln(stdout, "Usage: sentra library-inventory ROOTFS")
			return 0
		}
		if len(args) != 1 {
			err = errors.New("expected one dpkg root filesystem")
			break
		}
		var result scan.LibraryInventory
		result, err = scan.InventoryLibraries(ctx, args[0])
		if err == nil {
			err = writeFleetJSON(stdout, result)
		}
	case "runtime-fleet":
		var options runtimeobs.Options
		flags := flag.NewFlagSet("sentra runtime-fleet", flag.ContinueOnError)
		flags.SetOutput(stderr)
		host := flags.String("host", "", "operator-assigned host identity")
		pids := flags.String("pids", "", "explicit comma-separated PID allowlist")
		flags.StringVar(&options.Mode, "mode", "ebpf", "observation mode: ebpf or proc")
		flags.DurationVar(&options.Duration, "duration", 5*time.Second, "duration per process")
		if err := flags.Parse(args); err != nil {
			return fleetFlagExit(err)
		}
		var ids []int
		for _, pid := range strings.Split(*pids, ",") {
			value, err := strconv.Atoi(strings.TrimSpace(pid))
			if err != nil {
				fmt.Fprintln(stderr, "Expected an explicit comma-separated PID list.")
				return 2
			}
			ids = append(ids, value)
		}
		if flags.NArg() != 0 {
			err = errors.New("unexpected runtime-fleet positional argument")
			break
		}
		var capture runtimeobs.FleetCapture
		capture, err = runtimeobs.CaptureFleetNode(ctx, *host, ids, options)
		if len(capture.Observations) > 0 {
			if err != nil {
				fmt.Fprintf(stderr, "sentra: partial capture: %q\n", err.Error())
				partial = true
			}
			err = writeFleetJSON(stdout, capture)
		}
	case "runtime-correlate":
		var options scan.FleetOptions
		var advisories scan.AdvisoryOptions
		flags := flag.NewFlagSet("sentra runtime-correlate", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.StringVar(&options.Inventory, "inventory", "", "package-owned ELF library inventory")
		flags.StringVar(&options.HostKeys, "host-keys", "", "trusted host ID to Ed25519 key path map")
		policy := flags.String("fleet-policy", "", "check expected hosts and signed eBPF process coverage")
		flags.DurationVar(&options.MaxAge, "max-age", 24*time.Hour, "maximum capture age")
		flags.StringVar(&advisories.Path, "db", "", "local advisory snapshot")
		flags.StringVar(&advisories.ReleasePolicy, "db-release-policy", "", "optional trust policy for the advisory snapshot")
		if err := flags.Parse(args); err != nil {
			return fleetFlagExit(err)
		}
		if advisories.Path == "" && advisories.ReleasePolicy != "" {
			err = errors.New("--db-release-policy requires --db")
			break
		}
		if *policy != "" && options.HostKeys == "" {
			err = errors.New("--fleet-policy requires --host-keys")
			break
		}
		options.Captures = flags.Args()
		var report scan.FleetReport
		report, err = scan.CorrelateFleet(options, time.Now())
		if err == nil && *policy != "" {
			err = report.CheckFleetPolicy(*policy)
			partial = len(report.PolicyFailures) != 0
		}
		if err == nil && advisories.Path != "" {
			err = scan.MatchAdvisoriesContext(ctx, &report.Result, advisories)
			if err == nil {
				report.ElevateRuntimeMatches()
			}
		}
		if err == nil {
			err = writeFleetJSON(stdout, report)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	if partial {
		return 1
	}
	return 0
}

func writeFleetJSON(stdout io.Writer, value any) error {
	output := json.NewEncoder(stdout)
	output.SetIndent("", "  ")
	return output.Encode(value)
}

func fleetFlagExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}
