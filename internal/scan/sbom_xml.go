package scan

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

func xmlSBOMComponents(raw []byte) ([]bomComponent, error) {
	type scope struct {
		kind      string
		component int
	}
	var stack []scope
	var components []bomComponent
	var namespace string
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("invalid CycloneDX XML")
		}
		switch element := token.(type) {
		case xml.Directive:
			return nil, errors.New("CycloneDX XML directives are unsupported")
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(element)) != 0 {
				return nil, errors.New("unexpected text outside CycloneDX XML document")
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.StartElement:
			if len(stack) >= 128 {
				return nil, errors.New("CycloneDX XML exceeds the nesting limit")
			}
			if len(stack) == 0 {
				version, ok := strings.CutPrefix(element.Name.Space, "http://cyclonedx.org/schema/bom/")
				if namespace != "" || element.Name.Local != "bom" || !ok ||
					(version != "1.4" && version != "1.5" && version != "1.6" && version != "1.7") {
					return nil, errors.New("expected CycloneDX 1.4 through 1.7 XML root")
				}
				namespace = element.Name.Space
				stack = append(stack, scope{kind: "bom"})
				continue
			}
			parent := stack[len(stack)-1]
			var frame scope
			if element.Name.Space == namespace {
				switch element.Name.Local {
				case "components":
					if parent.kind == "bom" || parent.kind == "component" {
						frame.kind = "components"
					}
				case "component":
					if parent.kind == "components" {
						if len(components) >= maxResultRecords {
							return nil, errors.New("CycloneDX XML exceeds the component limit")
						}
						frame = scope{"component", len(components)}
						components = append(components, bomComponent{})
					}
				case "licenses":
					if parent.kind == "component" {
						frame = scope{"licenses", parent.component}
					}
				case "license", "expression":
					if parent.kind == "licenses" {
						component := &components[parent.component]
						var choice bomLicenseChoice
						if element.Name.Local == "license" {
							err = decoder.DecodeElement(&choice.License, &element)
						} else {
							err = decoder.DecodeElement(&choice.Expression, &element)
						}
						if err != nil {
							return nil, errors.New("invalid CycloneDX XML license")
						}
						component.Licenses = append(component.Licenses, choice)
						continue
					}
				case "properties":
					if parent.kind == "component" {
						frame = scope{"properties", parent.component}
					}
				case "name", "group", "version", "purl":
					if parent.kind == "component" {
						if err := readXMLSBOMField(decoder, element, &components[parent.component]); err != nil {
							return nil, err
						}
						continue
					}
				case "property":
					if parent.kind == "properties" {
						if err := readXMLSBOMField(decoder, element, &components[parent.component]); err != nil {
							return nil, err
						}
						continue
					}
				}
			}
			stack = append(stack, frame)
		}
	}
	if namespace == "" || len(stack) > 0 {
		return nil, errors.New("incomplete CycloneDX XML document")
	}
	return components, nil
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
