//go:build !linux

package elfid

import (
	"errors"
	"os"
)

func OpenRoot(string) (*os.File, error) {
	return nil, errors.New("filesystem library identification requires Linux")
}

func OpenBeneath(*os.File, string) (*os.File, error) {
	return nil, errors.New("filesystem library identification requires Linux")
}
