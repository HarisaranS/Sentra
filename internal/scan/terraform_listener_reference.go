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
				if local && fields.Attributes["count"] == nil && fields.Attributes["for_each"] == nil && !strings.ContainsAny(source, "\\${}:\x00") {
					target = path.Join(dir, source)
					if target == ".." || strings.HasPrefix(target, "../") {
						target = ""
					}
				}
			}
			index.addTerraformAlias(dir+"/"+block.Type+"."+kind, target)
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
			family := terraformListenerFamily{protocol: retainListenerLiteral(protocol)}
			if count != nil && each == nil {
				n, err := strconv.ParseInt(string(terraformAttributeRaw(raw, count)), 10, 64)
				if err == nil && n > 0 {
					family.count = n
				}
			}
			if each != nil && count == nil {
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
			if !index.overflow {
				index.families[key] = family
			}
		}
	}
	return nil
}

func (index *terraformRedirectIndex) addTerraformAlias(key, target string) {
	if index.aliases == nil {
		index.aliases = make(map[string]string)
	}
	if _, exists := index.aliases[key]; exists {
		index.aliases[key] = ""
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
			name, output, ok := strings.Cut(tail, ".")
			target := index.aliases[dir+"/module."+name]
			if !ok || target == "" {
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
		var name string
		if json.Unmarshal([]byte(selector), &name) == nil && strings.HasPrefix(selector, "\"") {
			if family.keys[name] {
				return family.protocol
			}
		} else if n, err := strconv.ParseInt(selector, 10, 64); err == nil && n >= 0 && n < family.count {
			return family.protocol
		}
		return nil
	}
	return nil
}

func terraformListenerReference(filename string, raw []byte, attribute *hcl.Attribute) string {
	if attribute == nil {
		return ""
	}
	traversal, diagnostics := hcl.AbsTraversalForExpr(attribute.Expr)
	if strings.HasSuffix(filename, ".tf.json") {
		var expression string
		if json.Unmarshal(terraformAttributeRaw(raw, attribute), &expression) != nil {
			return ""
		}
		ref, ok := strings.CutPrefix(expression, "${")
		if !ok || !strings.HasSuffix(ref, "}") {
			return ""
		}
		traversal, diagnostics = hclsyntax.ParseTraversalAbs([]byte(strings.TrimSuffix(ref, "}")), filename, hcl.InitialPos)
	}
	if diagnostics.HasErrors() || len(traversal) < 3 || len(traversal) > 4 {
		return ""
	}
	name, ok := traversal[1].(hcl.TraverseAttr)
	last, valid := traversal[len(traversal)-1].(hcl.TraverseAttr)
	if !ok || !valid {
		return ""
	}
	root := traversal.RootName()
	if root == "module" && len(traversal) == 3 {
		return root + "." + name.Name + "." + last.Name
	}
	if (root != "aws_lb_listener" && root != "aws_alb_listener") || last.Name != "arn" {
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
			if strings.Contains(key, "/") {
				return ""
			}
			quoted, _ := json.Marshal(key)
			ref += "[" + string(quoted) + "]"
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
	return ref
}
