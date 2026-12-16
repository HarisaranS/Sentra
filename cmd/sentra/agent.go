package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"

	"sentra/internal/agent"
)

func runAgent(ctx context.Context, args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra agent", flag.ContinueOnError)
	flags.SetOutput(stderr)
	filename := flags.String("config", "", "trusted managed runtime agent configuration")
	once := flags.Bool("once", false, "collect and attempt delivery once")
	if err := flags.Parse(args); err != nil {
		return fleetFlagExit(err)
	}
	if *filename == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Usage: sentra agent --config FILE [--once]")
		return 2
	}
	config, err := agent.LoadConfig(*filename)
	if err == nil {
		err = agent.Run(ctx, config, *once, slog.New(slog.NewTextHandler(stderr, nil)))
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	return 0
}
