package scan

import (
	"bytes"
	"regexp"
	"strings"
)

type LicenseDeclaration struct {
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Expression string `json:"expression"`
}

var spdxHeader = regexp.MustCompile(`^[ \t]*(?:(?://+|/\*+|\*+|#+|<!--|--|;)[ \t]*)?SPDX-License-Identifier:[ \t]*(.+)$`)
var spdxCharacters = regexp.MustCompile(`^[A-Za-z0-9(][A-Za-z0-9 .:+()\-]*$`)

// licenseDeclarations inventories explicit SPDX headers in the opening lines of text files.
func licenseDeclarations(filename string, data []byte) []LicenseDeclaration {
	prefix := data[:min(len(data), 8192)]
	if len(prefix) < len(data) {
		lastLine := bytes.LastIndexByte(prefix, '\n')
		if lastLine < 0 {
			return nil
		}
		prefix = prefix[:lastLine]
	}
	if !bytes.Contains(prefix, []byte("SPDX-License-Identifier:")) {
		return nil
	}
	var declarations []LicenseDeclaration
	line := 0
	for raw := range bytes.SplitSeq(prefix, []byte{'\n'}) {
		line++
		if line > 40 {
			break
		}
		match := spdxHeader.FindSubmatch(bytes.TrimSuffix(raw, []byte{'\r'}))
		if len(match) == 0 {
			continue
		}
		expression := strings.TrimSpace(string(match[1]))
		expression = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(expression, "*/"), "-->"))
		if len(expression) > 0 && len(expression) <= 200 && spdxCharacters.MatchString(expression) {
			declarations = append(declarations, LicenseDeclaration{Path: filename, Line: line, Expression: expression})
		}
	}
	return declarations
}
