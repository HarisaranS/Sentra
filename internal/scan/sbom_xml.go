package scan

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

func xmlSBOMComponents(raw []byte) ([]bomComponent, *sbomVEXScope, error) {
	type scope struct {
		kind     string
		index    int
		purlSeen bool
	}
	var stack []scope
	var components []bomComponent
	var product bomComponent
	var dependencies []bomDependency
	var metadataSeen, productSeen, dependenciesSeen bool
	var graphRecords int
	scopeValid := true
	var namespace string
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, errors.New("invalid CycloneDX XML")
		}
		switch element := token.(type) {
		case xml.Directive:
			return nil, nil, errors.New("CycloneDX XML directives are unsupported")
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(element)) != 0 {
				return nil, nil, errors.New("unexpected text outside CycloneDX XML document")
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.StartElement:
			if len(stack) >= 128 {
				return nil, nil, errors.New("CycloneDX XML exceeds the nesting limit")
			}
			if len(stack) == 0 {
				version, ok := strings.CutPrefix(element.Name.Space, "http://cyclonedx.org/schema/bom/")
				if namespace != "" || element.Name.Local != "bom" || !ok ||
					(version != "1.4" && version != "1.5" && version != "1.6" && version != "1.7") {
					return nil, nil, errors.New("expected CycloneDX 1.4 through 1.7 XML root")
				}
				namespace = element.Name.Space
				stack = append(stack, scope{kind: "bom"})
				continue
			}
			parent := stack[len(stack)-1]
			var frame scope
			if element.Name.Space == namespace {
				switch element.Name.Local {
				case "metadata":
					if parent.kind == "bom" {
						scopeValid = scopeValid && !metadataSeen
						metadataSeen = true
						frame.kind = "metadata"
					}
				case "dependencies":
					if parent.kind == "bom" {
						scopeValid = scopeValid && !dependenciesSeen
						dependenciesSeen = true
						frame.kind = "dependencies"
					}
				case "dependency":
					if scopeValid {
						graphRecords++
						if graphRecords > maxResultRecords {
							scopeValid = false
						} else if parent.kind == "dependencies" {
							frame = scope{kind: "dependency", index: len(dependencies)}
							dependencies = append(dependencies, bomDependency{Ref: sbomXMLAttr(element, "ref")})
						} else if parent.kind == "dependency" {
							frame.kind = "dependency-target"
							ref := sbomXMLAttr(element, "ref")
							scopeValid = ref != ""
							dependencies[parent.index].DependsOn = append(dependencies[parent.index].DependsOn, ref)
						} else if parent.kind == "dependency-target" {
							scopeValid = false
						}
					}
				case "components":
					if parent.kind == "bom" || parent.kind == "component" || parent.kind == "product" {
						frame.kind = "components"
					}
				case "component":
					switch parent.kind {
					case "metadata":
						scopeValid = scopeValid && !productSeen
						productSeen = true
						frame.kind = "product"
						product.Ref = sbomXMLAttr(element, "bom-ref")
					case "components":
						if len(components) >= maxResultRecords {
							return nil, nil, errors.New("CycloneDX XML exceeds the component limit")
						}
						frame = scope{kind: "component", index: len(components)}
						components = append(components, bomComponent{Ref: sbomXMLAttr(element, "bom-ref")})
					}
				case "licenses":
					if parent.kind == "component" {
						frame = scope{kind: "licenses", index: parent.index}
					}
				case "license", "expression":
					if parent.kind == "licenses" {
						component := &components[parent.index]
						var choice bomLicenseChoice
						if element.Name.Local == "license" {
							err = decoder.DecodeElement(&choice.License, &element)
						} else {
							err = decoder.DecodeElement(&choice.Expression, &element)
						}
						if err != nil {
							return nil, nil, errors.New("invalid CycloneDX XML license")
						}
						component.Licenses = append(component.Licenses, choice)
						continue
					}
				case "properties":
					if parent.kind == "component" || parent.kind == "product" {
						frame = scope{kind: "properties", index: parent.index}
						if parent.kind == "product" {
							frame.index = -1
						}
					}
				case "name", "group", "version", "purl":
					if parent.kind == "component" || parent.kind == "product" {
						if element.Name.Local == "purl" {
							scopeValid = scopeValid && !parent.purlSeen
							stack[len(stack)-1].purlSeen = true
						}
						component := &product
						if parent.kind == "component" {
							component = &components[parent.index]
						}
						if err := readXMLSBOMField(decoder, element, component); err != nil {
							return nil, nil, err
						}
						continue
					}
				case "property":
					if parent.kind == "properties" {
						component := &product
						if parent.index >= 0 {
							component = &components[parent.index]
						}
						if err := readXMLSBOMField(decoder, element, component); err != nil {
							return nil, nil, err
						}
						continue
					}
				}
			}
			stack = append(stack, frame)
		}
	}
	if namespace == "" || len(stack) > 0 {
		return nil, nil, errors.New("incomplete CycloneDX XML document")
	}
	var vexScope *sbomVEXScope
	if scopeValid && len(dependencies) > 0 {
		vexScope = buildSBOMVEXScope(product, components, dependencies)
	}
	return components, vexScope, nil
}

func sbomXMLAttr(element xml.StartElement, name string) string {
	var value string
	seen := false
	for _, attr := range element.Attr {
		if attr.Name.Space == "" && attr.Name.Local == name {
			if seen {
				return ""
			}
			value, seen = attr.Value, true
		}
	}
	return value
}

func readXMLSBOMField(decoder *xml.Decoder, element xml.StartElement, component *bomComponent) error {
	var value string
	if err := decoder.DecodeElement(&value, &element); err != nil {
		return errors.New("invalid CycloneDX XML component field")
	}
	value = strings.TrimSpace(value)
	switch element.Name.Local {
	case "name":
		component.Name = value
	case "group":
		component.Group = value
	case "version":
		component.Version = value
	case "purl":
		component.PURL = value
	case "property":
		for _, attr := range element.Attr {
			if attr.Name.Space == "" && attr.Name.Local == "name" {
				component.Properties = append(component.Properties, bomProperty{Name: attr.Value, Value: value})
				break
			}
		}
	}
	return nil
}
