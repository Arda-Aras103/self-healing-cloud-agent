package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type mockPublisher struct {
	mu      sync.Mutex
	events  []LogEvent
	healthy bool
	pubErr  error
}

func (m *mockPublisher) Publish(_ context.Context, event LogEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pubErr != nil {
		return m.pubErr
	}
	m.events = append(m.events, event)
	return nil
}

func (m *mockPublisher) Healthy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.healthy
}

func (m *mockPublisher) Close() error { return nil }

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestHealthzEndpoint(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	handler := NewHTTPHandler(pub, "logs_queue", discardLogger())

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	pub.healthy = false
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when unhealthy, got %d", rec2.Code)
	}
}

func TestIngestValidPayload(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	handler := NewHTTPHandler(pub, "logs_queue", discardLogger())

	payload := `{"service":"auth-api","environment":"staging","level":"error","message":"Connection refused"}`
	req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	if len(pub.events) != 1 {
		t.Fatalf("expected 1 published event, got %d", len(pub.events))
	}
	got := pub.events[0]
	if got.Service != "auth-api" || got.Environment != "staging" || got.Level != "ERROR" {
		t.Fatalf("unexpected normalized event: %+v", got)
	}
	if got.EventID == "" || got.Timestamp == "" {
		t.Fatalf("expected auto-populated event_id and timestamp, got %+v", got)
	}
	if _, err := time.Parse(time.RFC3339, got.Timestamp); err != nil {
		t.Fatalf("invalid RFC3339 timestamp %q: %v", got.Timestamp, err)
	}
}

func TestIngestValidationErrors(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	handler := NewHTTPHandler(pub, "logs_queue", discardLogger())

	tests := []struct {
		name       string
		method     string
		body       string
		wantStatus int
	}{
		{
			name:       "wrong method",
			method:     http.MethodGet,
			body:       "",
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "malformed json",
			method:     http.MethodPost,
			body:       `{"service":`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown field rejected",
			method:     http.MethodPost,
			body:       `{"service":"api","environment":"dev","level":"INFO","message":"ok","extra":"nope"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing service",
			method:     http.MethodPost,
			body:       `{"environment":"dev","level":"INFO","message":"ok"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid environment",
			method:     http.MethodPost,
			body:       `{"service":"api","environment":"qa","level":"INFO","message":"ok"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid level",
			method:     http.MethodPost,
			body:       `{"service":"api","environment":"dev","level":"DEBUG","message":"ok"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing message",
			method:     http.MethodPost,
			body:       `{"service":"api","environment":"prod","level":"CRITICAL","message":"   "}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid timestamp format",
			method:     http.MethodPost,
			body:       `{"service":"api","environment":"dev","level":"INFO","message":"ok","timestamp":"yesterday"}`,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/ingest", bytes.NewBufferString(tc.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestIngestPublisherFailure(t *testing.T) {
	pub := &mockPublisher{healthy: true, pubErr: errors.New("broker down")}
	handler := NewHTTPHandler(pub, "logs_queue", discardLogger())

	payload := `{"service":"billing-worker","environment":"prod","level":"CRITICAL","message":"DB deadlock"}`
	req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable, got %d", rec.Code)
	}
}

func TestLogEventSerializationAndSimulation(t *testing.T) {
	now := time.Date(2026, 4, 15, 10, 30, 0, 0, time.UTC)
	event := GenerateSimulatedEvent(now)

	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var decoded LogEvent
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	if err := decoded.ValidateAndNormalize(now); err != nil {
		t.Fatalf("simulated event failed validation: %v", err)
	}
	if decoded.Timestamp != "2026-04-15T10:30:00Z" {
		t.Fatalf("unexpected timestamp: %s", decoded.Timestamp)
	}
}
