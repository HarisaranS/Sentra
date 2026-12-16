package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var jiraSite = regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net$`)
var jiraProject = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,19}$`)
var jiraType = regexp.MustCompile(`^[0-9]{1,20}$`)
var jiraIssueKey = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,19}-[0-9]+$`)
var linearUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type ticketItem struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	URL        string `json:"url"`
}
type ticketClient struct {
	client             *http.Client
	host, email, token string
}

func runTicketPublish(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra ticket-publish", flag.ContinueOnError)
	flags.SetOutput(stderr)
	provider := flags.String("provider", "", "jira or linear")
	title := flags.String("title", "", "reviewed ticket title")
	bodyFile := flags.String("body-file", "", "reviewed description file")
	key := flags.String("key", "", "stable finding or remediation key")
	tokenFile := flags.String("token-file", "", "private API token file")
	site := flags.String("jira-site", "", "Jira Cloud HTTPS origin")
	project := flags.String("jira-project", "", "Jira project key")
	issueType := flags.String("jira-type-id", "", "Jira issue type ID")
	email := flags.String("jira-email", "", "Jira account email")
	team := flags.String("linear-team", "", "Linear team UUID")
	if err := flags.Parse(args); err != nil {
		return fleetFlagExit(err)
	}
	jira := *provider == "jira" && jiraSite.MatchString(*site) && jiraProject.MatchString(*project) && jiraType.MatchString(*issueType) &&
		strings.Contains(*email, "@") && !strings.ContainsAny(*email, ": \t\r\n") && *team == ""
	linear := *provider == "linear" && linearUUID.MatchString(*team) && *site == "" && *project == "" && *issueType == "" && *email == ""
	if flags.NArg() != 0 || (!jira && !linear) || len(*title) > 255 || strings.TrimSpace(*title) == "" ||
		len(*key) > 256 || strings.TrimSpace(*key) == "" || *bodyFile == "" || *tokenFile == "" {
		fmt.Fprintln(stderr, "Provide --provider, --title, --body-file, --key, --token-file and the selected provider's destination flags.")
		return 2
	}
	body, err := readPublisherFile(*bodyFile, 32<<10, false)
	if err != nil {
		fmt.Fprintln(stderr, "sentra: could not read the reviewed ticket description")
		return 2
	}
	secret, err := readPublisherFile(*tokenFile, 4096, true)
	if err != nil {
		fmt.Fprintln(stderr, "sentra: could not read the private token file")
		return 2
	}
	defer clear(secret)
	token := strings.TrimSpace(string(secret))
	if len(token) < 16 || strings.ContainsAny(token, " \t\r\n") {
		fmt.Fprintln(stderr, "sentra: invalid API token")
		return 2
	}
	client := ticketClient{host: *site, email: *email, token: token, client: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var result ticketItem
	if jira {
		result, err = client.jiraTicket(ctx, *project, *issueType, *key, *title, string(body))
	} else {
		client.host = "https://api.linear.app"
		result, err = client.linearTicket(ctx, *team, *key, *title, string(body))
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	if json.NewEncoder(stdout).Encode(result) != nil {
		return 2
	}
	return 0
}

func (c ticketClient) post(ctx context.Context, path string, in, out any, want int) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.host+path, bytes.NewReader(raw))
	if err != nil {
		return errors.New("could not prepare ticket request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.email != "" {
		req.SetBasicAuth(c.email, c.token)
	} else {
		req.Header.Set("Authorization", c.token)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return errors.New("ticket API request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		return fmt.Errorf("ticket API returned HTTP %d", res.StatusCode)
	}
	raw, err = io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if err != nil || len(raw) > 2<<20 || json.Unmarshal(raw, out) != nil {
		return errors.New("invalid ticket API response")
	}
	return nil
}

func (c ticketClient) jiraTicket(ctx context.Context, project, issueType, stableKey, title, body string) (ticketItem, error) {
	marker := fmt.Sprintf("sentra-%x", sha256.Sum256([]byte(stableKey)))
	type jiraIssue struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	var page struct {
		Issues        []jiraIssue `json:"issues"`
		NextPageToken string      `json:"nextPageToken"`
	}
	result := func(issue jiraIssue) (ticketItem, error) {
		if issue.ID == "" || !jiraIssueKey.MatchString(issue.Key) || !strings.HasPrefix(issue.Key, project+"-") {
			return ticketItem{}, errors.New("invalid Jira issue response")
		}
		return ticketItem{ID: issue.ID, Identifier: issue.Key, URL: c.host + "/browse/" + issue.Key}, nil
	}
	query := map[string]any{"jql": fmt.Sprintf(`project = "%s" AND labels = "%s" ORDER BY created ASC`, project, marker),
		"fields": []string{"labels"}, "maxResults": 10}
	if err := c.post(ctx, "/rest/api/3/search/jql", query, &page, http.StatusOK); err != nil {
		return ticketItem{}, err
	}
	if len(page.Issues) > 0 {
		return result(page.Issues[0])
	}
	if page.NextPageToken != "" {
		return ticketItem{}, errors.New("Jira search returned an incomplete deduplication result")
	}
	paragraphs := make([]map[string]any, 0)
	for _, line := range strings.Split(strings.ReplaceAll(strings.TrimSpace(body), "\r\n", "\n"), "\n") {
		p := map[string]any{"type": "paragraph"}
		if line != "" {
			p["content"] = []map[string]string{{"type": "text", "text": line}}
		}
		paragraphs = append(paragraphs, p)
	}
	payload := map[string]any{"fields": map[string]any{"summary": title, "project": map[string]string{"key": project},
		"issuetype": map[string]string{"id": issueType}, "labels": []string{marker},
		"description": map[string]any{"version": 1, "type": "doc", "content": paragraphs}}}
	var issue jiraIssue
	if err := c.post(ctx, "/rest/api/3/issue", payload, &issue, http.StatusCreated); err != nil {
		return ticketItem{}, err
	}
	return result(issue)
}

func linearTicketID(team, key string) string {
	digest := sha256.Sum256([]byte("sentra-linear\x00" + team + "\x00" + key))
	digest[6] = digest[6]&0x0f | 0x40
	digest[8] = digest[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

func (c ticketClient) linearTicket(ctx context.Context, team, key, title, body string) (ticketItem, error) {
	id := linearTicketID(team, key)
	lookup := func() (ticketItem, error) {
		var reply struct {
			Data struct {
				Team *struct {
					Issues struct {
						Nodes []ticketItem `json:"nodes"`
					} `json:"issues"`
				} `json:"team"`
			} `json:"data"`
			Errors []json.RawMessage `json:"errors"`
		}
		query := `query SentraIssue($team: String!, $id: ID!) { team(id:$team) { issues(filter:{id:{eq:$id}}, first:1, includeArchived:true) { nodes { id identifier url } } } }`
		err := c.post(ctx, "/graphql", map[string]any{"query": query, "variables": map[string]string{"team": team, "id": id}}, &reply, http.StatusOK)
		if err != nil {
			return ticketItem{}, err
		}
		if len(reply.Errors) > 0 || reply.Data.Team == nil {
			return ticketItem{}, errors.New("Linear issue lookup failed")
		}
		nodes := reply.Data.Team.Issues.Nodes
		if len(nodes) > 0 {
			return validateLinearTicket(id, nodes[0])
		}
		return ticketItem{}, nil
	}
	if item, err := lookup(); err != nil || item.ID != "" {
		return item, err
	}
	var response struct {
		Data struct {
			Create struct {
				Success bool       `json:"success"`
				Issue   ticketItem `json:"issue"`
			} `json:"issueCreate"`
		} `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	query := `mutation SentraIssueCreate($input: IssueCreateInput!) { issueCreate(input:$input) { success issue { id identifier url } } }`
	input := map[string]string{"id": id, "title": title, "description": body, "teamId": team}
	err := c.post(ctx, "/graphql", map[string]any{"query": query, "variables": map[string]any{"input": input}}, &response, http.StatusOK)
	if err == nil && len(response.Errors) == 0 && response.Data.Create.Success {
		return validateLinearTicket(id, response.Data.Create.Issue)
	}
	if item, lookupErr := lookup(); lookupErr == nil && item.ID != "" {
		return item, nil
	}
	if err != nil {
		return ticketItem{}, err
	}
	return ticketItem{}, errors.New("Linear did not confirm issue creation")
}

func validateLinearTicket(id string, item ticketItem) (ticketItem, error) {
	u, err := url.Parse(item.URL)
	if err != nil || u.Scheme != "https" || u.Host != "linear.app" || u.User != nil || item.ID != id || item.Identifier == "" {
		return ticketItem{}, errors.New("invalid Linear issue response")
	}
	return item, nil
}
