package client

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/judahsecurity/judah-runtime-agent/internal/report"
)

func sample() *report.Report {
	return &report.Report{SchemaVersion: 1, Host: report.Host{HostID: "h"}, Packages: []report.Package{},
		Processes: []report.Process{}, Libraries: []report.Library{}, Listeners: []report.Listener{}, Connections: []report.Connection{}}
}

func server(t *testing.T, statuses ...int) (*httptest.Server, *int32) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if r.URL.Path != Path || r.Method != http.MethodPost {
			t.Errorf("request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tfasm_test" || r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("headers: %v", r.Header)
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatalf("body is not gzip: %v", err)
		}
		var got report.Report
		if err := json.NewDecoder(zr).Decode(&got); err != nil || got.Host.HostID != "h" {
			t.Errorf("body: %+v %v", got, err)
		}
		w.WriteHeader(statuses[min(int(n)-1, len(statuses)-1)])
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func client(url string) *Client {
	return &Client{URL: url + "/", Key: "tfasm_test", Attempts: 3, Backoff: time.Millisecond}
}

func TestRetriesServerErrorsThenSucceeds(t *testing.T) {
	srv, calls := server(t, 503, 429, 202)
	if err := client(srv.URL).Send(context.Background(), sample()); err != nil {
		t.Fatal(err)
	}
	if *calls != 3 {
		t.Errorf("calls = %d, want 3", *calls)
	}
}

func TestDoesNotRetryRejection(t *testing.T) {
	srv, calls := server(t, 401)
	err := client(srv.URL).Send(context.Background(), sample())
	var perm *PermanentError
	if !errors.As(err, &perm) || perm.Status != 401 {
		t.Fatalf("err = %v", err)
	}
	if *calls != 1 {
		t.Errorf("calls = %d, want 1", *calls)
	}
}

func TestGivesUpAfterAttempts(t *testing.T) {
	srv, calls := server(t, 500)
	if err := client(srv.URL).Send(context.Background(), sample()); err == nil {
		t.Fatal("expected failure")
	}
	if *calls != 3 {
		t.Errorf("calls = %d, want 3", *calls)
	}
}

func TestInvalidReportIsNotSent(t *testing.T) {
	srv, calls := server(t, 202)
	r := sample()
	r.Connections = make([]report.Connection, report.Caps["connections"]+1)
	if err := client(srv.URL).Send(context.Background(), r); err == nil {
		t.Fatal("over-cap report sent")
	}
	if *calls != 0 {
		t.Error("server was called")
	}
}
