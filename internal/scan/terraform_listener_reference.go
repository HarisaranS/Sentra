package scan

import (
	"encoding/json"
	"path"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

type terraformListenerFamily struct {
	count    int64
	keys     map[string]bool
	protocol json.RawMessage
}

func (index *terraformRedirectIndex) collectTerraform(filename string, raw []byte, blocks hcl.Blocks) error {
	dir := path.Dir(filename)
	for _, block := range blocks {
		kind := block.Labels[0]
		switch block.Type {
		case "module", "output":
			fields, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{
				{Name: "source"}, {Name: "value"}, {Name: "count"}, {Name: "for_each"},
			}})
			if diagnostics.HasErrors() {
				continue
			}
			target := ""
			if block.Type == "output" {
				if ref := terraformListenerReference(filename, raw, fields.Attributes["value"]); ref != "" {
					target = dir + "/" + ref
				}
			} else {
				var source string
				local := json.Unmarshal(terraformAttributeRaw(raw, fields.Attributes["source"]), &source) == nil &&
					(strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../"))
				if local && !strings.ContainsAny(source, "\\${}:\x00") {
					target = path.Join(dir, source)
					if target == ".." || strings.HasPrefix(target, "../") {
						target = ""
					}
				}
			}
			key := dir + "/" + block.Type + "." + kind
			_, duplicate := index.aliases[key]
			index.addTerraformAlias(key, target)
			if block.Type == "module" && !duplicate && target != "" {
				index.addTerraformFamily(key, fields.Attributes["count"], fields.Attributes["for_each"], nil)
			}
		case "resource":
			if kind != "aws_lb_listener" && kind != "aws_alb_listener" {
				continue
			}
			key := dir + "/" + kind + "." + block.Labels[1]
			if _, duplicate := index.protocols[key]; duplicate {
				index.protocols[key] = nil
				delete(index.families, key)
				continue
			}
			fields, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{Attributes: []hcl.AttributeSchema{
				{Name: "protocol"}, {Name: "count"}, {Name: "for_each"},
			}})
			if diagnostics.HasErrors() {
				index.add(key, nil)
				continue
			}
			protocol := terraformAttributeRaw(raw, fields.Attributes["protocol"])
			count, each := fields.Attributes["count"], fields.Attributes["for_each"]
			if count == nil && each == nil {
				index.add(key, protocol)
				continue
			}
			index.add(key, nil)
			index.addTerraformFamily(key, count, each, protocol)
		}
	}
	return nil
}

func (index *terraformRedirectIndex) addTerraformFamily(key string, count, each *hcl.Attribute, protocol json.RawMessage) {
	if count == nil && each == nil || index.overflow {
		return
	}
	family := terraformListenerFamily{protocol: retainListenerLiteral(protocol)}
	if count != nil && each == nil {
		v, diagnostics := count.Expr.Value(nil)
		if !diagnostics.HasErrors() && v.IsKnown() && !v.IsNull() && v.Type() == cty.Number {
			n, accuracy := v.AsBigFloat().Int64()
			if accuracy == 0 && n > 0 {
				family.count = n
			}
		}
	} else if count == nil {
		v, diagnostics := each.Expr.Value(nil)
		if !diagnostics.HasErrors() && v.IsKnown() && !v.IsNull() && v.Type().IsObjectType() {
			family.keys = make(map[string]bool)
			for key := range v.Type().AttributeTypes() {
				family.keys[key] = true
			}
		}
	}
	if index.families == nil {
		index.families = make(map[string]terraformListenerFamily)
	}
	index.families[key] = family
}

func (index *terraformRedirectIndex) addTerraformAlias(key, target string) {
	if index.aliases == nil {
		index.aliases = make(map[string]string)
	}
	if _, exists := index.aliases[key]; exists {
		index.aliases[key] = ""
		delete(index.families, key)
	} else if len(index.aliases) >= maxResultRecords {
		index.overflow = true
	} else {
		index.aliases[key] = target
	}
}

func (index *terraformRedirectIndex) resolveTerraform(key string) json.RawMessage {
	for range 32 {
		separator := strings.LastIndexByte(key, '/')
		if separator < 0 {
			return nil
		}
		dir, ref := key[:separator], key[separator+1:]
		if prefix, tail, module := strings.Cut(ref, "."); module && prefix == "module" {
			dot := strings.LastIndexByte(tail, '.')
			if dot < 0 {
				return nil
			}
			name, output := tail[:dot], tail[dot+1:]
			name, selector, indexed := strings.Cut(name, "[")
			moduleKey := dir + "/module." + name
			family, repeated := index.families[moduleKey]
			target := index.aliases[moduleKey]
			if target == "" || indexed != repeated || indexed && !family.contains(strings.TrimSuffix(selector, "]")) {
				return nil
			}
			key = index.aliases[target+"/output."+output]
			continue
		}
		resource, selector, indexed := strings.Cut(ref, "[")
		if !indexed {
			return index.protocols[key]
		}
		family := index.families[dir+"/"+resource]
		selector = strings.TrimSuffix(selector, "]")
		if family.contains(selector) {
			return family.protocol
		}
		return nil
	}
	return nil
}

func (family terraformListenerFamily) contains(selector string) bool {
	if strings.HasPrefix(selector, `"`) {
		var name string
		return json.Unmarshal([]byte(selector), &name) == nil && family.keys[name]
	}
	n, err := strconv.ParseInt(selector, 10, 64)
	return err == nil && n >= 0 && n < family.count
}

func terraformListenerReference(filename string, raw []byte, attribute *hcl.Attribute) string {
	if attribute == nil {
		return ""
	}
	expr := attribute.Expr
	if strings.HasSuffix(filename, ".tf.json") {
		var expression string
		if json.Unmarshal(terraformAttributeRaw(raw, attribute), &expression) != nil {
			return ""
		}
		ref, ok := strings.CutPrefix(expression, "${")
		if !ok || !strings.HasSuffix(ref, "}") {
			return ""
		}
		parsed, diagnostics := hclsyntax.ParseExpression([]byte(strings.TrimSuffix(ref, "}")), filename, hcl.InitialPos)
		if diagnostics.HasErrors() {
			return ""
		}
		expr = parsed
	}
	traversal := staticListenerTraversal(expr, 0)
	if len(traversal) < 3 || len(traversal) > 4 {
		return ""
	}
	name, ok := traversal[1].(hcl.TraverseAttr)
	last, valid := traversal[len(traversal)-1].(hcl.TraverseAttr)
	if !ok || !valid {
		return ""
	}
	root := traversal.RootName()
	if root != "module" && ((root != "aws_lb_listener" && root != "aws_alb_listener") || last.Name != "arn") {
		return ""
	}
	ref := root + "." + name.Name
	if len(traversal) == 4 {
		selector, ok := traversal[2].(hcl.TraverseIndex)
		if !ok {
			return ""
		}
		switch selector.Key.Type() {
		case cty.String:
			key := selector.Key.AsString()
			quoted, _ := json.Marshal(key)
			ref += "[" + strings.ReplaceAll(string(quoted), "/", "\\u002f") + "]"
		case cty.Number:
			n, accuracy := selector.Key.AsBigFloat().Int64()
			if accuracy != 0 || n < 0 {
				return ""
			}
			ref += "[" + strconv.FormatInt(n, 10) + "]"
		default:
			return ""
		}
	}
	if root == "module" {
		ref += "." + last.Name
	}
	return ref
}

func staticListenerTraversal(expr hcl.Expression, depth int) hcl.Traversal {
	if depth >= 16 {
		return nil
	}
	if traversal, diagnostics := hcl.AbsTraversalForExpr(expr); !diagnostics.HasErrors() {
		return traversal
	}
	switch value := expr.(type) {
	case *hclsyntax.ParenthesesExpr:
		return staticListenerTraversal(value.Expression, depth+1)
	case *hclsyntax.IndexExpr:
		base := staticListenerTraversal(value.Collection, depth+1)
		key, diagnostics := value.Key.Value(nil)
		if len(base) > 0 && !diagnostics.HasErrors() && key.IsKnown() && !key.IsNull() {
			return append(base, hcl.TraverseIndex{Key: key})
		}
	case *hclsyntax.RelativeTraversalExpr:
		base := staticListenerTraversal(value.Source, depth+1)
		if len(base) > 0 {
			return append(base, value.Traversal...)
		}
	case *hclsyntax.ConditionalExpr:
		condition, diagnostics := value.Condition.Value(nil)
		if !diagnostics.HasErrors() && condition.IsKnown() && !condition.IsNull() && condition.Type() == cty.Bool {
			if condition.True() {
				return staticListenerTraversal(value.TrueResult, depth+1)
			}
			return staticListenerTraversal(value.FalseResult, depth+1)
		}
	}
	return nil
}
