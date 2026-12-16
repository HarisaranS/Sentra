package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

type secretRule struct {
	id      string
	pattern *regexp.Regexp
	path    *regexp.Regexp
}

type secretRulesKey struct{}

var customSecretRuleID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// WithSecretRules loads a trusted configuration for this scan. Matches report
// rule IDs and locations only.
func WithSecretRules(ctx context.Context, filename string) (context.Context, error) {
	raw, err := readLocal(filename, 64<<10)
	if err != nil {
		return ctx, err
	}
	var config struct {
		Rules []struct {
			ID          string `json:"id"`
			Pattern     string `json:"pattern"`
			PathPattern string `json:"path_pattern,omitempty"`
		} `json:"rules"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || decoder.Decode(new(any)) != io.EOF || len(config.Rules) == 0 || len(config.Rules) > 32 {
		return ctx, errors.New("expected one JSON secret rule configuration with 1 to 32 rules")
	}
	seen := make(map[string]bool, len(rules)+len(config.Rules))
	for _, rule := range rules {
		seen[rule.id] = true
	}
	custom := make([]secretRule, 0, len(config.Rules))
	for _, rule := range config.Rules {
		if !customSecretRuleID.MatchString(rule.ID) || seen[rule.ID] || len(rule.Pattern) == 0 || len(rule.Pattern) > 1024 || len(rule.PathPattern) > 1024 {
			return ctx, errors.New("invalid or duplicate custom secret rule")
		}
		pattern, err := regexp.Compile(rule.Pattern)
		if err != nil || pattern.Match(nil) {
			return ctx, fmt.Errorf("invalid nonempty match pattern for custom secret rule %q", rule.ID)
		}
		compiled := secretRule{id: rule.ID, pattern: pattern}
		if rule.PathPattern != "" {
			compiled.path, err = regexp.Compile(rule.PathPattern)
			if err != nil {
				return ctx, fmt.Errorf("invalid path pattern for custom secret rule %q", rule.ID)
			}
		}
		custom = append(custom, compiled)
		seen[rule.ID] = true
	}
	return context.WithValue(ctx, secretRulesKey{}, custom), nil
}
