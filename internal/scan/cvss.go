package scan

import (
	"math"
	"strings"
)

// cvss3Base implements the CVSS 3.0/3.1 base equations. Temporal and
// environmental metrics do not contribute to a base score.
func cvss3Base(vector string) (float64, bool) {
	version, rest, ok := strings.Cut(vector, "/")
	if !ok || (version != "CVSS:3.0" && version != "CVSS:3.1") {
		return 0, false
	}
	metrics := make(map[string]string)
	for part := range strings.SplitSeq(rest, "/") {
		key, value, valid := strings.Cut(part, ":")
		if _, duplicate := metrics[key]; !valid || key == "" || value == "" || duplicate {
			return 0, false
		}
		metrics[key] = value
	}
	weights := map[string]map[string]float64{
		"AV": {"N": .85, "A": .62, "L": .55, "P": .2},
		"AC": {"L": .77, "H": .44},
		"PR": {"N": .85, "L": .62, "H": .27},
		"UI": {"N": .85, "R": .62},
		"C":  {"H": .56, "L": .22, "N": 0},
		"I":  {"H": .56, "L": .22, "N": 0},
		"A":  {"H": .56, "L": .22, "N": 0},
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return 0, false
	}
	if scope == "C" {
		weights["PR"]["L"] = .68
		weights["PR"]["H"] = .5
	}
	base := make(map[string]float64, 7)
	for key, values := range weights {
		value, valid := values[metrics[key]]
		if !valid {
			return 0, false
		}
		base[key] = value
	}
	iss := 1 - (1-base["C"])*(1-base["I"])*(1-base["A"])
	impact := 6.42 * iss
	factor := 1.0
	if scope == "C" {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
		factor = 1.08
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * base["AV"] * base["AC"] * base["PR"] * base["UI"]
	// The specification first rounds to five decimal places to eliminate
	// floating-point noise, then rounds upward to the next tenth.
	total := int64(math.Round(math.Min(10, (impact+exploitability)*factor) * 100000))
	return float64((total+9999)/10000) / 10, true
}

func cvssSeverity(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "unknown"
	}
}
