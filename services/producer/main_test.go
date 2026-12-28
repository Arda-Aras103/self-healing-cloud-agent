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

func TestHealthzMethodNotAllowed(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	handler := NewHTTPHandler(pub, "logs_queue", discardLogger())

	req := httptest.NewRequest(http.MethodPost, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed, got %d", rec.Code)
	}
}

func TestIngestTrailingJSONOversizedAndPreservedFields(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	handler := NewHTTPHandler(pub, "logs_queue", discardLogger())

	t.Run("trailing json object rejected", func(t *testing.T) {
		body := `{"service":"api","environment":"dev","level":"INFO","message":"ok"}{"extra":1}`
		req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for trailing JSON, got %d", rec.Code)
		}
	})

	t.Run("oversized payload returns 413", func(t *testing.T) {
		hugeMsg := string(bytes.Repeat([]byte("a"), maxIngestBodyBytes+128))
		body := `{"service":"api","environment":"dev","level":"INFO","message":"` + hugeMsg + `"}`
		req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for oversized body, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("explicit event_id and timestamp preserved", func(t *testing.T) {
		body := `{"event_id":"evt-custom","service":"api","environment":"PROD","level":"warning","message":"slow","timestamp":"2026-12-26T10:00:00Z"}`
		req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d", rec.Code)
		}
		got := pub.events[len(pub.events)-1]
		if got.EventID != "evt-custom" || got.Timestamp != "2026-12-26T10:00:00Z" || got.Environment != "prod" || got.Level != "WARNING" {
			t.Fatalf("unexpected event: %+v", got)
		}
	})
}

func TestRunSimulatorPublishesAndStopsOnCancel(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)
		runSimulator(ctx, pub, 10*time.Millisecond, discardLogger())
	}()

	deadline := time.After(500 * time.Millisecond)
	for {
		pub.mu.Lock()
		count := len(pub.events)
		pub.mu.Unlock()
		if count >= 2 {
			break
		}
		select {
		case <-deadline:
			cancel()
			t.Fatalf("timed out waiting for simulated events, got %d", count)
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("runSimulator did not stop after context cancellation")
	}
}

func TestRunSimulatorContinuesOnPublishError(t *testing.T) {
	pub := &mockPublisher{healthy: true, pubErr: errors.New("temporary broker outage")}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()

	runSimulator(ctx, pub, 10*time.Millisecond, discardLogger())
}

func TestLoadConfigAndEnvOrDefault(t *testing.T) {
	t.Setenv("RABBITMQ_URL", "")
	t.Setenv("LOGS_QUEUE", "")
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("SIMULATE_INTERVAL", "")

	cfg := loadConfig("  BOTH ")
	if cfg.RabbitMQURL != defaultRabbitMQURL || cfg.LogsQueue != defaultLogsQueue || cfg.HTTPAddr != defaultHTTPAddr {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	if cfg.SimulateInterval != defaultSimulateInterval || cfg.Mode != "both" {
		t.Fatalf("unexpected interval/mode: %+v", cfg)
	}

	t.Setenv("RABBITMQ_URL", "amqp://custom:5672/")
	t.Setenv("LOGS_QUEUE", "custom_logs")
	t.Setenv("HTTP_ADDR", ":9090")
	t.Setenv("SIMULATE_INTERVAL", "250ms")
	cfg2 := loadConfig("http")
	if cfg2.RabbitMQURL != "amqp://custom:5672/" || cfg2.LogsQueue != "custom_logs" || cfg2.HTTPAddr != ":9090" || cfg2.SimulateInterval != 250*time.Millisecond {
		t.Fatalf("unexpected custom config: %+v", cfg2)
	}

	t.Setenv("SIMULATE_INTERVAL", "-5s")
	cfg3 := loadConfig("simulate")
	if cfg3.SimulateInterval != defaultSimulateInterval {
		t.Fatalf("negative interval should fall back to default, got %v", cfg3.SimulateInterval)
	}
}

func TestRabbitMQPublisherUnconnectedGuards(t *testing.T) {
	pub := &RabbitMQPublisher{queue: "logs_queue", logger: discardLogger()}
	if pub.Healthy() {
		t.Fatal("unconnected publisher must report unhealthy")
	}
	if err := pub.Publish(context.Background(), LogEvent{Service: "api"}); err == nil {
		t.Fatal("expected error publishing on closed/nil channel")
	}
	if err := pub.Close(); err != nil {
		t.Fatalf("expected nil error closing empty publisher, got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewRabbitMQPublisher(ctx, "amqp://127.0.0.1:1/", "logs_queue", discardLogger()); err == nil {
		t.Fatal("expected error when dialing with cancelled context")
	}
}

func TestIngestBearerAuth(t *testing.T) {
	pub := &mockPublisher{healthy: true}
	handler := NewHTTPHandlerWithAuth(pub, "logs_queue", "super-secret-token", discardLogger())
	payload := `{"service":"auth-api","environment":"dev","level":"ERROR","message":"timeout"}`

	t.Run("rejects missing header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(payload))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("rejects wrong token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(payload))
		req.Header.Set("Authorization", "Bearer wrong-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("accepts valid bearer token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/ingest", bytes.NewBufferString(payload))
		req.Header.Set("Authorization", "Bearer super-secret-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}
