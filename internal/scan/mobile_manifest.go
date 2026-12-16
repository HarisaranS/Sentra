package scan

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"regexp"
	"slices"
	"unicode/utf16"

	"google.golang.org/protobuf/encoding/protowire"
)

const androidNamespace = "http://schemas.android.com/apk/res/android"

func protoFields(data []byte, field func(protowire.Number, []byte)) bool {
	for len(data) > 0 {
		number, kind, tag := protowire.ConsumeTag(data)
		if tag < 0 {
			return false
		}
		data = data[tag:]
		switch kind {
		case protowire.BytesType:
			value, length := protowire.ConsumeBytes(data)
			if length < 0 {
				return false
			}
			field(number, value)
			data = data[length:]
		case protowire.VarintType, protowire.Fixed32Type, protowire.Fixed64Type:
			length := protowire.ConsumeFieldValue(number, kind, data)
			if length < 0 {
				return false
			}
			data = data[length:]
		default:
			return false
		}
	}
	return true
}

type androidProtoElement struct {
	namespace, name      string
	attributes, children [][]byte
}

func readProtoElement(node []byte) (element androidProtoElement, valid bool) {
	var data []byte
	valid = protoFields(node, func(number protowire.Number, value []byte) {
		if number == 1 {
			data = value
		}
		if number == 2 {
			data = nil
		}
	})
	if !valid || data == nil {
		return element, valid
	}
	valid = protoFields(data, func(number protowire.Number, value []byte) {
		switch number {
		case 2:
			element.namespace = string(value)
		case 3:
			element.name = string(value)
		case 4:
			element.attributes = append(element.attributes, value)
		case 5:
			element.children = append(element.children, value)
		}
	})
	return element, valid
}

func (element androidProtoElement) attribute(namespace, name string) string {
	for _, data := range element.attributes {
		var ns, key, value string
		valid := protoFields(data, func(number protowire.Number, data []byte) {
			switch number {
			case 1:
				ns = string(data)
			case 2:
				key = string(data)
			case 3:
				value = string(data)
			}
		})
		if valid && ns == namespace && key == name {
			return value
		}
	}
	return ""
}

func readAABManifest(info *MobileArtifact, data []byte) {
	root, valid := readProtoElement(data)
	if !valid || root.namespace != "" || root.name != "manifest" {
		return
	}
	identifier := root.attribute("", "package")
	if !androidIdentifier.MatchString(identifier) {
		return
	}
	var permissions []string
	for _, node := range root.children {
		child, valid := readProtoElement(node)
		if !valid {
			return
		}
		if child.namespace != "" || (child.name != "uses-permission" && child.name != "uses-permission-sdk-23" && child.name != "uses-permission-sdk-m") {
			continue
		}
		if name := child.attribute(androidNamespace, "name"); androidIdentifier.MatchString(name) {
			permissions = append(permissions, name)
		}
	}
	slices.Sort(permissions)
	info.PackageID, info.ManifestDecoded, info.Permissions = identifier, true, slices.Compact(permissions)
}

var appleBundleIdentifier = regexp.MustCompile(`^[A-Za-z0-9.-]{1,255}$`)

func readIPAInfo(info *MobileArtifact, data []byte) {
	var identifier string
	if bytes.HasPrefix(data, []byte("bplist00")) {
		identifier = binaryPlistIdentifier(data)
	} else {
		var plist struct {
			XMLName xml.Name `xml:"plist"`
			Dict    struct {
				Entries []struct {
					XMLName xml.Name
					Value   string `xml:",chardata"`
				} `xml:",any"`
			} `xml:"dict"`
		}
		if xml.Unmarshal(data, &plist) != nil {
			return
		}
		for i := 0; i+1 < len(plist.Dict.Entries); i += 2 {
			key, value := plist.Dict.Entries[i], plist.Dict.Entries[i+1]
			if key.XMLName.Local == "key" && key.Value == "CFBundleIdentifier" && value.XMLName.Local == "string" {
				identifier = value.Value
				break
			}
		}
	}
	if appleBundleIdentifier.MatchString(identifier) {
		info.PackageID, info.ManifestDecoded = identifier, true
	}
}

// binaryPlistIdentifier reads the root dictionary's string entries without following
// nested object references or allocating from unchecked object lengths.
func binaryPlistIdentifier(data []byte) string {
	if len(data) < 40 {
		return ""
	}
	trailer := data[len(data)-32:]
	offsetWidth, refWidth := int(trailer[6]), int(trailer[7])
	count, top, table := binary.BigEndian.Uint64(trailer[8:]), binary.BigEndian.Uint64(trailer[16:]), binary.BigEndian.Uint64(trailer[24:])
	if offsetWidth < 1 || offsetWidth > 8 || refWidth < 1 || refWidth > 8 || table < 8 || table > uint64(len(data)-32) ||
		count > (uint64(len(data)-32)-table)/uint64(offsetWidth) || top >= count {
		return ""
	}
	object := func(ref uint64) []byte {
		if ref >= count {
			return nil
		}
		at := int(table) + int(ref)*offsetWidth
		offset := plistUint(data[at : at+offsetWidth])
		if offset < 8 || offset >= table {
			return nil
		}
		return data[offset:table]
	}
	dict := object(top)
	if len(dict) == 0 || dict[0]>>4 != 0xd {
		return ""
	}
	length, body := plistObjectLength(dict)
	if body == nil || length > len(body)/(2*refWidth) {
		return ""
	}
	values := length * refWidth
	for i := 0; i < values; i += refWidth {
		if plistString(object(plistUint(body[i:i+refWidth]))) == "CFBundleIdentifier" {
			return plistString(object(plistUint(body[values+i : values+i+refWidth])))
		}
	}
	return ""
}

func plistUint(data []byte) (value uint64) {
	for _, next := range data {
		value = value<<8 | uint64(next)
	}
	return value
}

func plistObjectLength(data []byte) (int, []byte) {
	if length := int(data[0] & 15); length < 15 {
		return length, data[1:]
	}
	if len(data) < 2 || data[1]>>4 != 1 || data[1]&15 > 3 {
		return 0, nil
	}
	width := 1 << (data[1] & 15)
	if len(data) < 2+width {
		return 0, nil
	}
	length := plistUint(data[2 : 2+width])
	if length > uint64(len(data)) {
		return 0, nil
	}
	return int(length), data[2+width:]
}

func plistString(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	size, body := plistObjectLength(data)
	if size > 255 || body == nil {
		return ""
	}
	switch data[0] >> 4 {
	case 5, 7:
		if size <= len(body) {
			return string(body[:size])
		}
	case 6:
		if size <= len(body)/2 {
			var units [255]uint16
			for i := range size {
				units[i] = binary.BigEndian.Uint16(body[2*i:])
			}
			return string(utf16.Decode(units[:size]))
		}
	}
	return ""
}
