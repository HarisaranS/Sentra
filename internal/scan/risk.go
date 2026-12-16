package scan

import "math"

type Risk struct {
	Score   int      `json:"score"`
	Tier    string   `json:"tier"`
	Reasons []string `json:"reasons"`
}

type RiskContext struct {
	InternetFacing bool
	Production     bool
}

func advisoryRisk(item advisory, context RiskContext) Risk {
	points := 0.0
	reasons := []string{}
	if item.CVSS != nil {
		points += *item.CVSS * 7
		reasons = append(reasons, "CVSS base score")
	} else {
		points += map[string]float64{"critical": 65, "high": 52, "medium": 32, "low": 12}[item.Severity]
		if item.Severity != "unknown" {
			reasons = append(reasons, "Advisory severity")
		}
	}
	if item.EPSS != nil {
		points += *item.EPSS * 20
		reasons = append(reasons, "EPSS probability")
	}
	if item.KEV {
		points += 20
		reasons = append(reasons, "Known exploited vulnerability")
	}
	if context.InternetFacing {
		points += 10
		reasons = append(reasons, "Internet-facing asset")
	}
	if context.Production {
		points += 5
		reasons = append(reasons, "Production asset")
	}
	score := int(math.Round(math.Min(100, points)))
	return Risk{Score: score, Tier: riskTier(score), Reasons: reasons}
}

func (risk *Risk) addEvidence(points int, reason string) {
	risk.Score = min(100, risk.Score+points)
	risk.Tier = riskTier(risk.Score)
	risk.Reasons = append(risk.Reasons, reason)
}

func riskTier(score int) string {
	tier := "informational"
	switch {
	case score >= 85:
		tier = "critical"
	case score >= 65:
		tier = "high"
	case score >= 40:
		tier = "medium"
	case score > 0:
		tier = "low"
	}
	return tier
}
