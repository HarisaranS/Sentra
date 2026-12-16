package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type githubTestTransport func(*http.Request) (*http.Response, error)

func (f githubTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestGitHubPublicationReusesExistingObjects(t *testing.T) {
	var prPosts, issuePosts int
	const link = "https://github.com/acme/demo/issues/12"
	var issueBody string
	transport := githubTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Fatal("missing credential")
		}
		code, output := 200, "[]"
		switch {
		case req.URL.Path == "/repos/acme/demo/pulls" && req.Method == "GET":
			if req.URL.Query().Get("head") != "acme:fix" || req.URL.Query().Get("base") != "main" {
				t.Fatal("incorrect PR filters")
			}
			if prPosts > 0 {
				output = `[{"number":11,"html_url":"https://github.com/acme/demo/pull/11"}]`
			}
		case req.URL.Path == "/repos/acme/demo/pulls" && req.Method == "POST":
			prPosts++
			var body map[string]any
			if json.NewDecoder(req.Body).Decode(&body) != nil || body["draft"] != true || body["head"] != "fix" {
				t.Fatal("PR is not a draft from the nominated branch")
			}
			code, output = 201, `{"number":11,"html_url":"https://github.com/acme/demo/pull/11"}`
		case req.URL.Path == "/repos/acme/demo/issues" && req.Method == "GET":
			if issuePosts > 0 {
				raw, _ := json.Marshal([]githubObject{{Number: 12, URL: link, Body: issueBody}})
				output = string(raw)
			}
		case req.URL.Path == "/repos/acme/demo/issues" && req.Method == "POST":
			issuePosts++
			var payload map[string]string
			if json.NewDecoder(req.Body).Decode(&payload) != nil || !strings.HasPrefix(payload["body"], "Reviewed body\n\n<!-- sentra:") {
				t.Fatal("issue lacks reviewed body and stable marker")
			}
			issueBody = payload["body"]
			code, output = 201, `{"number":12,"html_url":"`+link+`"}`
		default:
			t.Fatalf("unexpected API call %s %s", req.Method, req.URL.Path)
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(output))}, nil
	})
	publisher := githubPublisher{client: &http.Client{Transport: transport}, token: "fixture-token", root: "https://api.github.com/repos/acme/demo"}
	for range 2 {
		if object, err := publisher.pullRequest(context.Background(), "acme", "Fix", "Reviewed body", "fix", "main"); err != nil || object.Number != 11 {
			t.Fatalf("pull request: %+v, %v", object, err)
		}
		if object, err := publisher.issue(context.Background(), "Fix", "Reviewed body", "finding-12"); err != nil || object.Number != 12 {
			t.Fatalf("issue: %+v, %v", object, err)
		}
	}
	if prPosts != 1 || issuePosts != 1 {
		t.Fatalf("duplicate writes: %d PRs and %d issues", prPosts, issuePosts)
	}
}
