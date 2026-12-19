package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var terraformBucketReference = regexp.MustCompile(`^aws_s3_bucket\.([A-Za-z0-9_-]+)\.(?:id|bucket)$`)

type terraformS3Bucket struct {
	file, pointer, address, name string
}

type terraformS3Index struct {
	buckets []terraformS3Bucket
	blocks  map[string]bool
	unknown bool
}

func terraformLiteralString(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil || strings.Contains(value, "${") || strings.Contains(value, "%{") {
		return ""
	}
	return value
}

func (index *terraformS3Index) add(kind, filename, pointer, resource string, raw json.RawMessage, source bool) error {
	if kind != "aws_s3_bucket" && kind != "aws_s3_bucket_public_access_block" {
		return nil
	}
	name := terraformLiteralString(raw)
	address := ""
	if source && kind == "aws_s3_bucket" {
		address = path.Dir(filename) + "/" + resource
	}
	if kind == "aws_s3_bucket" {
		if len(index.buckets) >= maxResultRecords {
			return errors.New("Terraform S3 inventory exceeds the record limit")
		}
		index.buckets = append(index.buckets, terraformS3Bucket{filename, pointer, address, name})
		return nil
	}
	if source {
		expression := strings.TrimSpace(string(raw))
		var template string
		if json.Unmarshal(raw, &template) == nil {
			expression = ""
			if body, ok := strings.CutPrefix(template, "${"); ok && strings.HasSuffix(body, "}") {
				expression = strings.TrimSpace(strings.TrimSuffix(body, "}"))
			}
		}
		if match := terraformBucketReference.FindStringSubmatch(expression); match != nil {
			address = path.Dir(filename) + "/" + match[1]
		}
	}
	if address == "" && name == "" {
		index.unknown = true
		return nil
	}
	if index.blocks == nil {
		index.blocks = make(map[string]bool)
	}
	if len(index.blocks) >= maxResultRecords {
		return errors.New("Terraform S3 access block inventory exceeds the record limit")
	}
	if address != "" {
		index.blocks["address:"+address] = true
	} else {
		index.blocks["bucket:"+name] = true
	}
	return nil
}

func (index *terraformS3Index) finish(result *Result) error {
	if index.unknown {
		return nil
	}
	hasLiteralTarget := false
	for key := range index.blocks {
		if strings.HasPrefix(key, "bucket:") {
			hasLiteralTarget = true
			break
		}
	}
	for _, bucket := range index.buckets {
		if index.blocks["address:"+bucket.address] || index.blocks["bucket:"+bucket.name] ||
			(bucket.name == "" && bucket.address == "") {
			continue
		}
		if bucket.name == "" && hasLiteralTarget {
			continue
		}
		if recordCount(*result) >= maxResultRecords {
			return fmt.Errorf("%q: Terraform findings exceed the record limit", bucket.file)
		}
		result.Misconfigurations = append(result.Misconfigurations, Misconfiguration{
			Rule: "terraform-s3-public-access-block-missing", Path: bucket.file, Pointer: bucket.pointer,
			Severity: "high", Message: "No Terraform S3 public access block was found for this bucket.",
		})
	}
	return nil
}
