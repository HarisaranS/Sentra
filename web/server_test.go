package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRepositoryURL(t *testing.T) {
	for _, input := range []string{
		"https://github.com/HarisaranS/Browser_based_Parser",
		"https://github.com/HarisaranS/Browser_based_Parser.git/",
	} {
		got, ok := repositoryURL(input)
		if !ok || got != "https://github.com/HarisaranS/Browser_based_Parser.git" {
			t.Errorf("repositoryURL(%q) = %q, %t", input, got, ok)
		}
	}
	for _, input := range []string{
		"https://github.com.example.com/owner/repo", "https://user@github.com/owner/repo",
		"https://github.com/owner/repo?x=y", "https://github.com/owner/..",
		"https://github.com/owner/repo/tree/main", "file:///tmp/repo",
	} {
		if _, ok := repositoryURL(input); ok {
			t.Errorf("unexpected acceptance of %q", input)
		}
	}
}

func TestScanRequestGuards(t *testing.T) {
	const addr = "127.0.0.1:8765"
	server := handler(addr, "", nil)
	for _, tc := range []struct {
		name, host, origin, body string
		want                     int
	}{
		{"foreign host", "other.test", "http://" + addr, "{}", http.StatusForbidden},
		{"foreign origin", addr, "https://other.test", "{}", http.StatusForbidden},
		{"missing origin", addr, "", "{}", http.StatusForbidden},
		{"trailing JSON", addr, "http://" + addr, "{}{}", http.StatusBadRequest},
		{"unsupported repository", addr, "http://" + addr, `{"kind":"github","target":"https://example.com/o/r"}`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://"+tc.host+"/api/scan", strings.NewReader(tc.body))
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("HTTP %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestScanModes(t *testing.T) {
	modes := map[string]string{
		"github": "repo", "fs": "fs", "repo": "repo", "staged": "staged",
		"changes": "changes", "image": "image", "rootfs": "rootfs", "vm": "vm",
		"archive": "archive", "rpm": "rpm", "mobile": "mobile", "binary": "binary",
		"iac": "iac", "kubernetes": "kubernetes", "kubernetes-live": "kubernetes", "sbom": "sbom",
	}
	for mode, command := range modes {
		t.Run(mode, func(t *testing.T) {
			target := "/tmp/test artifact"
			switch mode {
			case "github":
				target = "https://github.com/owner/repo"
			case "kubernetes-live":
				target = "test-context"
			}
			args, repo, err := (scanRequest{Kind: mode, Target: target, From: "main"}).arguments("/tmp/db.json")
			if err != nil {
				t.Fatal(err)
			}
			if args[0] != command || args[1] != "--format=cyclonedx" ||
				args[len(args)-2] != "--" || args[len(args)-1] != target {
				t.Fatalf("unexpected arguments: %q", args)
			}
			if (repo != "") != (mode == "github") {
				t.Fatalf("unexpected clone URL %q", repo)
			}
		})
	}
}

func TestDockerScanArguments(t *testing.T) {
	for _, kind := range []string{"docker-local", "docker-pull"} {
		for _, target := range []string{
			"frikky/shuffle:app_sdk",
			"registry.example.com:5000/team/app:v1",
			"frikky/shuffle@sha256:73ba0b194479fff3297b8da2524f95231a953c7f8461f728a4c49cb82ab4efbb",
		} {
			args, repo, err := (scanRequest{Kind: kind, Target: target, Ref: "ignored"}).arguments("/tmp/db.json")
			if err != nil || repo != "" || strings.Join(args, " ") != "image --format=cyclonedx --db=/tmp/db.json -- "+target {
				t.Errorf("%s %s: args = %q, repo = %q, err = %v", kind, target, args, repo, err)
			}
		}
		for _, target := range []string{"--help", "https://example.com/app", "/tmp/image.tar", "image latest", "image;ls"} {
			if _, _, err := (scanRequest{Kind: kind, Target: target}).arguments(""); err == nil {
				t.Errorf("%s unexpectedly accepted %q", kind, target)
			}
		}
	}
}
