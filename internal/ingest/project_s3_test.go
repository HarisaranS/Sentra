package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

type objectTransport func(*http.Request) (*http.Response, error)

func (fn objectTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestS3ProjectObjectProtocol(t *testing.T) {
	body := []byte(`{"schema_version":1}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	var stored string
	client := &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/fixture/sentra/reports/demo/"+digest || !strings.HasPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=fixture/") {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		status, response := 200, ""
		switch req.Method {
		case http.MethodPut:
			if req.Header.Get("If-None-Match") != "*" {
				t.Fatal("PUT must be conditional")
			}
			if stored != "" {
				status, response = 412, "<Error><Code>PreconditionFailed</Code></Error>"
			} else {
				data, err := io.ReadAll(req.Body)
				req.Body.Close()
				if err != nil || string(data) != string(body) {
					t.Fatalf("invalid stored bytes: %v", err)
				}
				stored = string(data)
			}
		case http.MethodGet:
			response = stored
		default:
			t.Fatalf("unexpected method %s", req.Method)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response)), ContentLength: int64(len(response))}, nil
	})}
	store := newProjectS3("https://objects.example", "us-east-1", "fixture", aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "test-secret"}, client)
	for range 2 {
		if err := store.put(context.Background(), "demo", digest, body); err != nil {
			t.Fatal(err)
		}
	}
	stored = "corrupt"
	if _, err := store.read(context.Background(), "demo", digest); err == nil {
		t.Fatal("accepted a corrupted object")
	}
}

func TestLiveProjectS3(t *testing.T) {
	config := os.Getenv("SENTRA_TEST_S3_CONFIG")
	if config == "" {
		t.Skip("requires a disposable S3 provider and test credentials")
	}
	store, err := loadProjectS3(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := store.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(store.bucket)}); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"fixture":"Sentra live S3"}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	if err := store.put(ctx, "demo", digest, body); err != nil {
		t.Fatal(err)
	}
	_, err = store.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(store.bucket),
		Key: aws.String("sentra/reports/demo/" + digest), IfNoneMatch: aws.String("*"), Body: strings.NewReader("replacement")})
	var response interface{ HTTPStatusCode() int }
	if !errors.As(err, &response) || response.HTTPStatusCode() != 412 {
		t.Fatalf("provider did not enforce conditional writes: %v", err)
	}
	if err := store.put(ctx, "demo", digest, body); err != nil {
		t.Fatal(err)
	}
	got, err := store.read(ctx, "demo", digest)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("verified read did not return the original value: %v", err)
	}
}
