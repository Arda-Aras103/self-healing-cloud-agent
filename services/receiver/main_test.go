package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type fakeAcker struct {
	acked       bool
	nacked      bool
	nackRequeue bool
	ackErr      error
	nackErr     error
}

func (f *fakeAcker) Ack(_ bool) error {
	f.acked = true
	return f.ackErr
}

func (f *fakeAcker) Nack(_ bool, requeue bool) error {
	f.nacked = true
	f.nackRequeue = requeue
	return f.nackErr
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestParseIncident(t *testing.T) {
	valid := []byte(`{
		"incident_id": "inc-1",
		"service": "auth-api",
		"environment": "PROD",
		"level": "CRITICAL",
		"severity": "critical",
		"original_log": "Database deadlock occurred",
		"diagnosis": "Concurrent lock contention",
		"action": "escalate_human",
		"remediation_status": "blocked_prod",
		"dry_run": true,
		"timestamp": "2026-04-15T12:00:00Z"
	}`)

	got, err := ParseIncident(valid)
	if err != nil {
		t.Fatalf("expected valid parse, got error: %v", err)
	}
	if got.Severity != "CRITICAL" || got.Environment != "prod" {
		t.Fatalf("unexpected normalized fields: %+v", got)
	}

	invalidCases := [][]byte{
		[]byte(`{not-json`),
		[]byte(`{"service":"api","severity":"EXTREME","original_log":"boom"}`),
		[]byte(`{"severity":"HIGH","original_log":"boom"}`),
		[]byte(`{"service":"api","severity":"LOW"}`),
	}
	for i, raw := range invalidCases {
		if _, err := ParseIncident(raw); err == nil {
			t.Fatalf("case %d: expected error, got nil", i)
		}
	}
}

func TestSeverityRoutingAndWebhook(t *testing.T) {
	var hits atomic.Int32
	var received IncidentEvent

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("failed to decode webhook body: %v", err)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	router := NewIncidentRouter(srv.URL, 2*time.Second, discardLogger())

	lowPayload := []byte(`{"service":"checkout","environment":"dev","severity":"LOW","original_log":"health ok","action":"no_action","remediation_status":"no_action"}`)
	lowAck := &fakeAcker{}
	if err := router.HandleDelivery(context.Background(), lowPayload, lowAck); err != nil {
		t.Fatalf("unexpected error for LOW severity: %v", err)
	}
	if !lowAck.acked || lowAck.nacked {
		t.Fatalf("expected Ack for LOW incident, got %+v", lowAck)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 webhook calls for LOW severity, got %d", hits.Load())
	}

	medPayload := []byte(`{"service":"checkout","environment":"staging","severity":"MEDIUM","original_log":"slow query","action":"no_action","remediation_status":"no_action"}`)
	medAck := &fakeAcker{}
	if err := router.HandleDelivery(context.Background(), medPayload, medAck); err != nil {
		t.Fatalf("unexpected error for MEDIUM severity: %v", err)
	}
	if !medAck.acked || hits.Load() != 0 {
		t.Fatalf("expected Ack and 0 webhook calls for MEDIUM severity")
	}

	critPayload := []byte(`{"incident_id":"inc-42","service":"billing-worker","environment":"prod","severity":"CRITICAL","original_log":"DB deadlock","diagnosis":"Lock contention","action":"escalate_human","remediation_status":"blocked_prod","dry_run":true}`)
	critAck := &fakeAcker{}
	if err := router.HandleDelivery(context.Background(), critPayload, critAck); err != nil {
		t.Fatalf("unexpected error for CRITICAL severity: %v", err)
	}
	if !critAck.acked || critAck.nacked {
		t.Fatalf("expected Ack after webhook success, got %+v", critAck)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 webhook call, got %d", hits.Load())
	}
	if received.IncidentID != "inc-42" || received.Severity != "CRITICAL" {
		t.Fatalf("unexpected webhook payload: %+v", received)
	}
}

func TestHandleDeliveryMalformedNackWithoutRequeue(t *testing.T) {
	router := NewIncidentRouter("", time.Second, discardLogger())
	acker := &fakeAcker{}

	err := router.HandleDelivery(context.Background(), []byte(`{bad json`), acker)
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if acker.acked || !acker.nacked || acker.nackRequeue {
		t.Fatalf("expected Nack(requeue=false) for malformed JSON, got %+v", acker)
	}
}

func TestHandleDeliveryWebhookFailureRequeues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	router := NewIncidentRouter(srv.URL, time.Second, discardLogger())
	acker := &fakeAcker{}
	payload := []byte(`{"service":"auth-api","environment":"staging","severity":"HIGH","original_log":"service crash"}`)

	err := router.HandleDelivery(context.Background(), payload, acker)
	if err == nil {
		t.Fatal("expected webhook failure error")
	}
	if acker.acked || !acker.nacked || !acker.nackRequeue {
		t.Fatalf("expected Nack(requeue=true) on webhook 500, got %+v", acker)
	}
}

func TestHandleDeliveryWebhookTimeoutRequeues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	router := NewIncidentRouter(srv.URL, 50*time.Millisecond, discardLogger())
	acker := &fakeAcker{}
	payload := []byte(`{"service":"auth-api","environment":"staging","severity":"CRITICAL","original_log":"db down"}`)

	err := router.HandleDelivery(context.Background(), payload, acker)
	if err == nil {
		t.Fatal("expected webhook timeout error")
	}
	if !acker.nacked || !acker.nackRequeue {
		t.Fatalf("expected Nack(requeue=true) on timeout, got %+v", acker)
	}
}

func TestShouldAlertAndRouterDefaults(t *testing.T) {
	if !ShouldAlert("high") || !ShouldAlert(" CRITICAL ") {
		t.Fatal("expected HIGH and CRITICAL to trigger alerts")
	}
	if ShouldAlert("LOW") || ShouldAlert("MEDIUM") || ShouldAlert("") {
		t.Fatal("expected LOW/MEDIUM/empty not to trigger alerts")
	}

	router := NewIncidentRouter("   ", 0, discardLogger())
	if router.httpClient.Timeout != defaultWebhookTimeout {
		t.Fatalf("expected default timeout %v, got %v", defaultWebhookTimeout, router.httpClient.Timeout)
	}
	if err := router.SendWebhook(context.Background(), IncidentEvent{Service: "api"}); err != nil {
		t.Fatalf("expected no-op nil error when webhookURL is empty, got %v", err)
	}

	badRouter := NewIncidentRouter("://bad-url", time.Second, discardLogger())
	if err := badRouter.SendWebhook(context.Background(), IncidentEvent{Service: "api"}); err == nil {
		t.Fatal("expected request build error for malformed webhook URL")
	}
}

func TestHandleDeliveryHighWithoutWebhookAndAckNackErrors(t *testing.T) {
	t.Run("high severity without webhook still acks", func(t *testing.T) {
		router := NewIncidentRouter("", time.Second, discardLogger())
		acker := &fakeAcker{}
		payload := []byte(`{"service":"auth-api","environment":"prod","severity":"CRITICAL","original_log":"panic"}`)
		if err := router.HandleDelivery(context.Background(), payload, acker); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !acker.acked || acker.nacked {
			t.Fatalf("expected Ack without webhook, got %+v", acker)
		}
	})

	t.Run("malformed payload nack error propagates", func(t *testing.T) {
		router := NewIncidentRouter("", time.Second, discardLogger())
		acker := &fakeAcker{nackErr: errors.New("channel closed")}
		err := router.HandleDelivery(context.Background(), []byte(`{bad`), acker)
		if err == nil || !errors.Is(err, acker.nackErr) {
			t.Fatalf("expected wrapped nack error, got %v", err)
		}
	})

	t.Run("webhook failure nack error propagates", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()

		router := NewIncidentRouter(srv.URL, time.Second, discardLogger())
		acker := &fakeAcker{nackErr: errors.New("nack failed")}
		payload := []byte(`{"service":"auth-api","environment":"staging","severity":"HIGH","original_log":"502"}`)
		err := router.HandleDelivery(context.Background(), payload, acker)
		if err == nil || !errors.Is(err, acker.nackErr) {
			t.Fatalf("expected wrapped nack error after webhook failure, got %v", err)
		}
	})

	t.Run("ack error propagates", func(t *testing.T) {
		router := NewIncidentRouter("", time.Second, discardLogger())
		acker := &fakeAcker{ackErr: errors.New("ack failed")}
		payload := []byte(`{"service":"auth-api","environment":"dev","severity":"LOW","original_log":"ok"}`)
		err := router.HandleDelivery(context.Background(), payload, acker)
		if err == nil || !errors.Is(err, acker.ackErr) {
			t.Fatalf("expected wrapped ack error, got %v", err)
		}
	})
}

func TestLoadConfigAndDialWithRetryCancel(t *testing.T) {
	t.Setenv("RABBITMQ_URL", "")
	t.Setenv("INCIDENTS_QUEUE", "")
	t.Setenv("ALERT_WEBHOOK_URL", "")
	t.Setenv("WEBHOOK_TIMEOUT", "")

	cfg := loadConfig()
	if cfg.RabbitMQURL != defaultRabbitMQURL || cfg.IncidentsQueue != defaultIncidentsQueue || cfg.WebhookTimeout != defaultWebhookTimeout {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	t.Setenv("RABBITMQ_URL", "amqp://broker:5672/")
	t.Setenv("INCIDENTS_QUEUE", "alerts_q")
	t.Setenv("ALERT_WEBHOOK_URL", " https://hooks.example/alert ")
	t.Setenv("WEBHOOK_TIMEOUT", "12s")
	cfg2 := loadConfig()
	if cfg2.RabbitMQURL != "amqp://broker:5672/" || cfg2.IncidentsQueue != "alerts_q" || cfg2.AlertWebhookURL != "https://hooks.example/alert" || cfg2.WebhookTimeout != 12*time.Second {
		t.Fatalf("unexpected custom config: %+v", cfg2)
	}

	t.Setenv("WEBHOOK_TIMEOUT", "not-a-duration")
	cfg3 := loadConfig()
	if cfg3.WebhookTimeout != defaultWebhookTimeout {
		t.Fatalf("invalid duration should fall back to default, got %v", cfg3.WebhookTimeout)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dialWithRetry(ctx, "amqp://127.0.0.1:1/", discardLogger()); err == nil {
		t.Fatal("expected dialWithRetry to fail when context is cancelled")
	}
}

func TestSendWebhookBlocksMetadataAndRedirects(t *testing.T) {
	inc := IncidentEvent{
		Service:     "auth-api",
		Environment: "staging",
		Severity:    "CRITICAL",
		OriginalLog: "crash",
	}

	t.Run("blocks cloud metadata host", func(t *testing.T) {
		router := NewIncidentRouter("http://169.254.169.254/latest/meta-data/", time.Second, discardLogger())
		if err := router.SendWebhook(context.Background(), inc); err == nil {
			t.Fatal("expected metadata webhook URL to be blocked")
		}
	})

	t.Run("blocks non-http scheme", func(t *testing.T) {
		router := NewIncidentRouter("file:///etc/passwd", time.Second, discardLogger())
		if err := router.SendWebhook(context.Background(), inc); err == nil {
			t.Fatal("expected non-http scheme to be blocked")
		}
	})

	t.Run("disables redirects", func(t *testing.T) {
		targetHit := false
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHit = true
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redirector.Close()

		router := NewIncidentRouter(redirector.URL, time.Second, discardLogger())
		if err := router.SendWebhook(context.Background(), inc); err == nil {
			t.Fatal("expected redirect webhook to fail")
		}
		if targetHit {
			t.Fatal("webhook client must not follow redirects")
		}
	})
}
