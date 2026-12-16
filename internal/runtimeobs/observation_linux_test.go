package runtimeobs

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRuntimeMapAndCaptureParsing(t *testing.T) {
	maps := "1000-2000 r-xp 0000 08:01 123  /usr/lib/a library.so\n" +
		"2000-3000 rw-p 0000 08:01 123  /usr/lib/a library.so\n" +
		"3000-4000 r-xp 0000 08:01 123  /usr/lib/a library.so\n"
	fingerprints := map[string]bool{}
	if err := readMaps(strings.NewReader(maps), fingerprints, func(mappedLibrary) {}); err != nil || len(fingerprints) != 1 {
		t.Fatalf("unexpected executable fingerprints: %v, %v", fingerprints, err)
	}
	count, err := parseCapture("@mapped: 8\nsentra mmap count begin\n@mapped: 12\nsentra mmap count end\n@mapped: 0\n")
	if err != nil || count != 12 {
		t.Fatalf("capture count %d, error %v", count, err)
	}
	if _, err := parseCapture("@mapped: 4"); err == nil {
		t.Fatal("truncated capture accepted")
	}
}

func TestProcObservationOmitsPathsAndAddresses(t *testing.T) {
	result, err := Observe(context.Background(), Options{PID: os.Getpid(), Duration: time.Second, Mode: "proc"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.ExecutableSHA256) != 64 || len(result.MappingFingerprints) == 0 || result.MmapEvents != nil {
		t.Fatalf("invalid process observation: %+v", result)
	}
	bytes, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bytes), "/proc/") || strings.Contains(string(bytes), "runtimeobs.test") {
		t.Fatalf("observation contains raw process paths: %s", bytes)
	}
}
