//go:build linux

package runtimeobs

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLiveEBPFFileBackedMmap(t *testing.T) {
	if os.Getenv("SENTRA_LIVE_EBPF_HELPER") == "1" {
		executable, err := os.Open("/proc/self/exe")
		if err != nil {
			t.Fatal(err)
		}
		defer executable.Close()
		for range 600 {
			mapping, err := unix.Mmap(int(executable.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE)
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.Munmap(mapping); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		return
	}
	if os.Getenv("SENTRA_LIVE_EBPF_TEST") != "1" {
		t.Skip("set SENTRA_LIVE_EBPF_TEST=1 on a Linux host with permission to attach bpftrace")
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestLiveEBPFFileBackedMmap$")
	helper.Env = append(os.Environ(), "SENTRA_LIVE_EBPF_HELPER=1")
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = helper.Process.Kill()
		_ = helper.Wait()
	}()
	count, err := captureMmaps(context.Background(), helper.Process.Pid, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("tracer recorded no file-backed executable mappings from the selected process")
	}
}
