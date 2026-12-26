package main

import (
	"context"
	"encoding/json"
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
}

func (f *fakeAcker) Ack(_ bool) error {
	f.acked = true
	return nil
}

func (f *fakeAcker) Nack(_ bool, requeue bool) error {
	f.nacked = true
	f.nackRequeue = requeue
	return nil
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
