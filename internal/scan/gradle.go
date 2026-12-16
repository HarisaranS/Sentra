package scan

import (
	"fmt"
	"regexp"
	"strings"
)

var mavenCoordinate = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var mavenVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)

func gradlePackages(filename string, data []byte) ([]Package, error) {
	var packages []Package
	line := 0
	for raw := range strings.SplitSeq(string(data), "\n") {
		line++
		text := strings.TrimSpace(raw)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		coordinate, configurations, ok := strings.Cut(text, "=")
		if ok && coordinate == "empty" {
			continue
		}
		parts := strings.Split(coordinate, ":")
		if !ok || configurations == "" || len(parts) != 3 || !mavenCoordinate.MatchString(parts[0]) ||
			!mavenCoordinate.MatchString(parts[1]) || !mavenVersion.MatchString(parts[2]) {
			return nil, fmt.Errorf("invalid Gradle lock entry at line %d", line)
		}
		packages = append(packages, Package{Ecosystem: "maven", Name: parts[0] + ":" + parts[1], Version: parts[2], Source: filename})
	}
	return packages, nil
}
