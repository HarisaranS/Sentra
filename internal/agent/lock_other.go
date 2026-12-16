//go:build !linux

package agent

import (
	"errors"
	"os"
)

func lockSpool(string) (*os.File, error) {
	return nil, errors.New("the runtime agent requires Linux")
}

func openAgentInput(filename string) (*os.File, error) {
	return os.Open(filename)
}
