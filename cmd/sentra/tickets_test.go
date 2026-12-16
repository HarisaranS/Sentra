package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestTicketPublishProvidersReuseStableIdentity(t *testing.T) {
	const team = "00000000-0000-0000-0000-000000000001"
	const key = "demo:dependency:vulnerable"
	linearID := linearTicketID(team, key)
	jiraPosts, linearPosts := 0, 0
	transport := githubTestTransport(func(req *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		var input map[string]any
		if err := json.Unmarshal(raw, &input); err != nil {
			t.Fatal(err)
		}
		code, body := 200, ""
		switch req.URL.Host + req.URL.Path {
		case "demo.atlassian.net/rest/api/3/search/jql":
			if login, token, ok := req.BasicAuth(); !ok || login != "user@example.org" || token != "jira-token" {
				t.Fatal("Jira credential missing")
			}
			if !strings.Contains(input["jql"].(string), "labels = \"sentra-") {
				t.Fatal("missing Jira lookup marker")
			}
			body = `{"issues":[]}`
			if jiraPosts > 0 {
				body = `{"issues":[{"id":"12","key":"DEMO-17"}]}`
			}
		case "demo.atlassian.net/rest/api/3/issue":
			jiraPosts++
			fields := input["fields"].(map[string]any)
			if fields["description"].(map[string]any)["type"] != "doc" {
				t.Fatal("Jira description is not ADF")
			}
			code, body = 201, `{"id":"12","key":"DEMO-17"}`
		case "api.linear.app/graphql":
			if req.Header.Get("Authorization") != "linear-token" {
				t.Fatal("Linear key missing")
			}
			if strings.HasPrefix(input["query"].(string), "mutation") {
				linearPosts++
				fields := input["variables"].(map[string]any)["input"].(map[string]any)
				if fields["id"] != linearID || fields["teamId"] != team {
					t.Fatal("missing stable Linear issue ID")
				}
				body = fmt.Sprintf(`{"data":{"issueCreate":{"success":true,"issue":{"id":%q,"identifier":"ENG-4","url":"https://linear.app/demo/issue/ENG-4"}}}}`, linearID)
			} else {
				body = `{"data":{"team":{"issues":{"nodes":[]}}}}`
				if linearPosts > 0 {
					body = fmt.Sprintf(`{"data":{"team":{"issues":{"nodes":[{"id":%q,"identifier":"ENG-4","url":"https://linear.app/demo/issue/ENG-4"}]}}}}`, linearID)
				}
			}
		default:
			t.Fatalf("unexpected request %s", req.URL)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	client := &http.Client{Transport: transport}
	jira := ticketClient{client: client, host: "https://demo.atlassian.net", email: "user@example.org", token: "jira-token"}
	linear := ticketClient{client: client, host: "https://api.linear.app", token: "linear-token"}
	for range 2 {
		if ticket, err := jira.jiraTicket(context.Background(), "DEMO", "10001", key, "Upgrade", "Reviewed content"); err != nil || ticket.Identifier != "DEMO-17" {
			t.Fatalf("Jira %+v: %v", ticket, err)
		}
		if ticket, err := linear.linearTicket(context.Background(), team, key, "Upgrade", "Reviewed content"); err != nil || ticket.Identifier != "ENG-4" {
			t.Fatalf("Linear %+v: %v", ticket, err)
		}
	}
	if jiraPosts != 1 || linearPosts != 1 {
		t.Fatalf("duplicate creates: Jira %d, Linear %d", jiraPosts, linearPosts)
	}
}
