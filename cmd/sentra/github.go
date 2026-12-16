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
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var repositorySlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$`)
var branchName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$`)

type githubObject struct {
	Number int    `json:"number"`
	URL    string `json:"html_url"`
	Body   string `json:"body,omitempty"`
	Pull   any    `json:"pull_request,omitempty"`
}

type githubPublisher struct {
	client *http.Client
	token  string
	root   string
}

func runGitHubPublish(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sentra github-publish", flag.ContinueOnError)
	flags.SetOutput(stderr)
	repository := flags.String("repo", "", "GitHub repository owner/name")
	kind := flags.String("kind", "", "draft-pr or issue")
	title := flags.String("title", "", "reviewed title")
	bodyFile := flags.String("body-file", "", "reviewed Markdown body file")
	tokenFile := flags.String("token-file", "", "private file containing a GitHub token")
	head := flags.String("head", "", "existing, pushed branch in the destination repository")
	base := flags.String("base", "", "base branch for the pull request")
	key := flags.String("key", "", "stable remediation or finding key for issue deduplication")
	if err := flags.Parse(args); err != nil {
		return fleetFlagExit(err)
	}
	_, name, _ := strings.Cut(*repository, "/")
	validPR := *kind == "draft-pr" && branchName.MatchString(*head) && branchName.MatchString(*base) && *head != *base && *key == ""
	validIssue := *kind == "issue" && *head == "" && *base == "" && strings.TrimSpace(*key) != "" && len(*key) <= 256
	if flags.NArg() != 0 || !repositorySlug.MatchString(*repository) || name == "." || name == ".." ||
		(!validPR && !validIssue) || strings.TrimSpace(*title) == "" || len(*title) > 256 || *bodyFile == "" || *tokenFile == "" {
		fmt.Fprintln(stderr, "Provide --repo, --kind, --title, --body-file, --token-file and either --head with --base or an issue --key.")
		return 2
	}
	body, err := readPublisherFile(*bodyFile, 32<<10, false)
	if err != nil {
		fmt.Fprintln(stderr, "sentra: could not read the reviewed body file")
		return 2
	}
	secret, err := readPublisherFile(*tokenFile, 4096, true)
	if err != nil {
		fmt.Fprintln(stderr, "sentra: could not read the private token file")
		return 2
	}
	defer clear(secret)
	token := strings.TrimSpace(string(secret))
	if len(token) < 20 || strings.ContainsAny(token, " \t\r\n") {
		fmt.Fprintln(stderr, "sentra: invalid GitHub token")
		return 2
	}
	client := githubPublisher{token: token, root: "https://api.github.com/repos/" + *repository,
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var object githubObject
	if validPR {
		owner, _, _ := strings.Cut(*repository, "/")
		object, err = client.pullRequest(ctx, owner, *title, string(body), *head, *base)
	} else {
		object, err = client.issue(ctx, *title, string(body), *key)
	}
	if err != nil {
		fmt.Fprintf(stderr, "sentra: %q\n", err.Error())
		return 2
	}
	if err := json.NewEncoder(stdout).Encode(struct {
		Number int    `json:"number"`
		URL    string `json:"url"`
	}{object.Number, object.URL}); err != nil {
		return 2
	}
	return 0
}

func readPublisherFile(filename string, max int64, private bool) ([]byte, error) {
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || (private && info.Mode().Perm()&0077 != 0) || info.Size() > max {
		return nil, errors.New("invalid publication file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("publication file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, errors.New("could not read bounded publication file")
	}
	return data, nil
}

func (g githubPublisher) request(ctx context.Context, method, path string, data, out any) (int, bool, error) {
	var body io.Reader
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return 0, false, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.root+path, body)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := g.client.Do(req)
	if err != nil {
		return 0, false, errors.New("GitHub request failed")
	}
	defer res.Body.Close()
	if (method == http.MethodGet && res.StatusCode != http.StatusOK) ||
		(method == http.MethodPost && res.StatusCode != http.StatusCreated) {
		return res.StatusCode, false, fmt.Errorf("GitHub returned HTTP %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (8<<20)+1))
	if err != nil || len(raw) > 8<<20 || json.Unmarshal(raw, out) != nil {
		return res.StatusCode, false, errors.New("invalid GitHub response")
	}
	return res.StatusCode, strings.Contains(res.Header.Get("Link"), `rel="next"`), nil
}

func (g githubPublisher) pullRequest(ctx context.Context, owner, title, body, head, base string) (githubObject, error) {
	query := url.Values{"head": {owner + ":" + head}, "base": {base}, "state": {"open"}, "per_page": {"1"}}
	lookup := func() ([]githubObject, error) {
		var matches []githubObject
		_, _, err := g.request(ctx, http.MethodGet, "/pulls?"+query.Encode(), nil, &matches)
		return matches, err
	}
	matches, err := lookup()
	if err != nil {
		return githubObject{}, err
	}
	if len(matches) > 0 {
		return validateGitHubObject(matches[0])
	}
	var object githubObject
	status, _, err := g.request(ctx, http.MethodPost, "/pulls", map[string]any{"title": title, "body": body, "head": head, "base": base, "draft": true}, &object)
	if status == http.StatusUnprocessableEntity {
		if matches, lookupErr := lookup(); lookupErr == nil && len(matches) > 0 {
			return validateGitHubObject(matches[0])
		}
	}
	if err != nil {
		return object, err
	}
	return validateGitHubObject(object)
}

func (g githubPublisher) issue(ctx context.Context, title, body, key string) (githubObject, error) {
	marker := fmt.Sprintf("<!-- sentra:%x -->", sha256.Sum256([]byte(key)))
	for page := 1; page <= 100; page++ {
		var matches []githubObject
		_, more, err := g.request(ctx, http.MethodGet, "/issues?state=all&per_page=100&page="+strconv.Itoa(page), nil, &matches)
		if err != nil {
			return githubObject{}, err
		}
		for _, item := range matches {
			if item.Pull == nil && strings.HasSuffix(strings.TrimSpace(item.Body), marker) {
				return validateGitHubObject(item)
			}
		}
		if more {
			continue
		}
		var object githubObject
		_, _, err = g.request(ctx, http.MethodPost, "/issues", map[string]string{"title": title, "body": strings.TrimSpace(body) + "\n\n" + marker}, &object)
		if err != nil {
			return object, err
		}
		return validateGitHubObject(object)
	}
	return githubObject{}, errors.New("GitHub issue lookup exceeded 100 pages")
}

func validateGitHubObject(object githubObject) (githubObject, error) {
	parsed, err := url.Parse(object.URL)
	if err != nil || object.Number <= 0 || parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil {
		return githubObject{}, errors.New("GitHub did not return a valid publication URL")
	}
	return object, nil
}
