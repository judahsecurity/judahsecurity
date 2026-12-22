// Package client sends reports to Judah.
package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

const (
	MaxCompressed   = 8 << 20
	MaxUncompressed = 64 << 20
	Path            = "/api/v1/runtime/reports"
)

// Client posts reports with the organization's runtime agent key.
type Client struct {
	URL       string // Judah base URL
	Key       string
	UserAgent string
	HTTP      *http.Client
	Attempts  int           // total tries for a retryable failure
	Backoff   time.Duration // first wait; doubles each retry
}

// PermanentError is a rejection that retrying cannot fix (bad key, bad report).
type PermanentError struct {
	Status int
	Body   string
}

func (e *PermanentError) Error() string {
	return fmt.Sprintf("judah rejected the report: HTTP %d: %s", e.Status, e.Body)
}

// Encode returns the gzip-compressed JSON body, enforcing the size limits.
func Encode(r *report.Report) ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxUncompressed {
		return nil, fmt.Errorf("report is %d bytes uncompressed, over the %d limit", len(raw), MaxUncompressed)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxCompressed {
		return nil, fmt.Errorf("report is %d bytes compressed, over the %d limit", buf.Len(), MaxCompressed)
	}
	return buf.Bytes(), nil
}

// Send posts one report, retrying network errors, 429 and 5xx with backoff.
func (c *Client) Send(ctx context.Context, r *report.Report) error {
	if err := r.Validate(); err != nil {
		return err
	}
	body, err := Encode(r)
	if err != nil {
		return err
	}
	attempts, wait := max(c.Attempts, 1), c.Backoff
	if wait <= 0 {
		wait = 2 * time.Second
	}
	httpc := c.HTTP
	if httpc == nil {
		httpc = &http.Client{Timeout: 60 * time.Second}
	}
	var last error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return ctx.Err()
			}
			wait *= 2
		}
		last = c.post(ctx, httpc, body)
		var perm *PermanentError
		if last == nil || errors.As(last, &perm) {
			return last
		}
	}
	return fmt.Errorf("giving up after %d attempts: %w", attempts, last)
}

func (c *Client) post(ctx context.Context, httpc *http.Client, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+Path, bytes.NewReader(body))
	if err != nil {
		return &PermanentError{Body: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+c.Key)
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	default:
		return &PermanentError{Status: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
	}
}
