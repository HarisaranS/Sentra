//go:build !linux

package scan

import "os"

func openRegular(name string) (*os.File, error) {
	return os.Open(name)
}

func openOCIRootFile(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
