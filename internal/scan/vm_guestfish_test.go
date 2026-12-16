package scan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestfishInventoryUsesBoundedDownloads(t *testing.T) {
	directory := t.TempDir()
	const metadata = "ID=rocky\nVERSION_ID=9.7\n"
	if err := os.WriteFile(filepath.Join(directory, "metadata"), []byte(metadata), 0600); err != nil {
		t.Fatal(err)
	}
	var response strings.Builder
	for _, name := range inventoryPaths() {
		if name == rpmLocations[0]+"/rpmdb.sqlite" {
			fmt.Fprintf(&response, "true\n%d\nsentra-download-complete\n", len(metadata))
		} else {
			response.WriteString("false\n")
		}
	}
	var commands bytes.Buffer
	result, err := guestfishInventory(context.Background(), &commands, bufio.NewScanner(strings.NewReader(response.String())), "xfs", directory)
	if err != nil || len(result) != 1 || string(result[rpmLocations[0]+"/rpmdb.sqlite"]) != metadata ||
		!strings.Contains(commands.String(), fmt.Sprintf("download-offset /%s/rpmdb.sqlite %s 0 %d", rpmLocations[0], filepath.Join(directory, "metadata"), len(metadata))) {
		t.Fatalf("unexpected guestfish inventory: %v, %v", result, err)
	}
	commands.Reset()
	_, err = guestfishInventory(context.Background(), &commands, bufio.NewScanner(strings.NewReader(fmt.Sprintf("true\n%d\n", maxSourceBytes+1))), "xfs", directory)
	if err == nil || strings.Contains(commands.String(), "download-offset") {
		t.Fatalf("requested an oversized file: %q, %v", commands.String(), err)
	}
}
