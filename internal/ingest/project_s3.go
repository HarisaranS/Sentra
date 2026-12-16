package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

type projectS3 struct {
	client *s3.Client
	bucket string
}

var bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

func loadProjectS3(filename string) (*projectS3, error) {
	raw, err := readConfig(filename)
	if err != nil {
		return nil, err
	}
	var config struct {
		Endpoint string `json:"endpoint"`
		Bucket   string `json:"bucket"`
		Region   string `json:"region"`
	}
	if json.Unmarshal(raw, &config) != nil || !bucketPattern.MatchString(config.Bucket) || strings.TrimSpace(config.Region) == "" {
		return nil, errors.New("S3 storage requires a bucket and signing region")
	}
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, errors.New("S3 endpoint must be an HTTPS origin")
	}
	key, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
	if key == "" || secret == "" {
		return nil, errors.New("S3 storage requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
	}
	credentials := aws.Credentials{AccessKeyID: key, SecretAccessKey: secret, SessionToken: os.Getenv("AWS_SESSION_TOKEN"), Source: "Sentra environment"}
	client := newProjectS3(config.Endpoint, config.Region, config.Bucket, credentials, &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	return client, nil
}

func newProjectS3(endpoint, region, bucket string, credentials aws.Credentials, client *http.Client) *projectS3 {
	return &projectS3{bucket: bucket, client: s3.New(s3.Options{
		Region: region, BaseEndpoint: aws.String(endpoint), UsePathStyle: true, HTTPClient: client,
		Credentials:                aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil }),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		RetryMaxAttempts:           2,
	})}
}

func (s *projectS3) put(ctx context.Context, org, digest string, body []byte) error {
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String("sentra/reports/" + org + "/" + digest),
		Body: bytes.NewReader(body), IfNoneMatch: aws.String("*"), ContentType: aws.String("application/json"),
	})
	if err == nil {
		return nil
	}
	var response interface{ HTTPStatusCode() int }
	if errors.As(err, &response) && response.HTTPStatusCode() == http.StatusPreconditionFailed {
		_, err = s.read(ctx, org, digest)
		return err
	}
	return err
}

func (s *projectS3) read(ctx context.Context, org, digest string) ([]byte, error) {
	response, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String("sentra/reports/" + org + "/" + digest),
	})
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	return verifyProjectObject(response.Body, digest)
}
