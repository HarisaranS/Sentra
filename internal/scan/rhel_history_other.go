//go:build !linux

package scan

import "errors"

func lockCSAFHistory(string) (func(), error) {
	return nil, errors.New("persistent Red Hat history requires Linux")
}
