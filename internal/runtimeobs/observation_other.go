//go:build !linux

package runtimeobs

import (
	"context"
	"errors"
)

func observe(context.Context, Options) (Observation, error) {
	return Observation{}, errors.New("runtime observation requires Linux")
}
