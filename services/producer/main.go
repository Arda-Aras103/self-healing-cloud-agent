package main

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

const (
	defaultRabbitMQURL      = "amqp://guest:guest@localhost:5672/"
	defaultLogsQueue        = "logs_queue"
	defaultHTTPAddr         = ":8080"
	defaultSimulateInterval = 3 * time.Second
	maxIngestBodyBytes      = 64 * 1024
)

var (
	validEnvironments = map[string]struct{}{
		"dev":     {},
		"staging": {},
		"prod":    {},
	}
	validLevels = map[string]struct{}{
		"INFO":     {},
		"WARNING":  {},
		"ERROR":    {},
		"CRITICAL": {},
	}
)

// Config holds runtime configuration for the producer service.
type Config struct {
	RabbitMQURL      string
	LogsQueue        string
	HTTPAddr         string
	IngestAPIKey     string
	SimulateInterval time.Duration
	Mode             string
}

// LogEvent represents a structured application or infrastructure log event.
type LogEvent struct {
	EventID     string `json:"event_id,omitempty"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Level       string `json:"level"`
	Message     string `json:"message"`
	Timestamp   string `json:"timestamp"`
}

// Publisher publishes log events to a message broker.
type Publisher interface {
	Publish(ctx context.Context, event LogEvent) error
	Healthy() bool
	Close() error
}

// ValidateAndNormalize checks required fields and populates defaults.
func (e *LogEvent) ValidateAndNormalize(now time.Time) error {
	e.Service = strings.TrimSpace(e.Service)
	e.Environment = strings.ToLower(strings.TrimSpace(e.Environment))
	e.Level = strings.ToUpper(strings.TrimSpace(e.Level))
	e.Message = strings.TrimSpace(e.Message)
	e.Timestamp = strings.TrimSpace(e.Timestamp)
	e.EventID = strings.TrimSpace(e.EventID)

	if e.Service == "" {
		return errors.New("field 'service' is required")
	}
	if _, ok := validEnvironments[e.Environment]; !ok {
		return errors.New("field 'environment' must be one of: dev, staging, prod")
	}
	if _, ok := validLevels[e.Level]; !ok {
		return errors.New("field 'level' must be one of: INFO, WARNING, ERROR, CRITICAL")
	}
	if e.Message == "" {
		return errors.New("field 'message' is required")
	}

	if e.Timestamp == "" {
		e.Timestamp = now.UTC().Format(time.RFC3339)
	} else if _, err := time.Parse(time.RFC3339, e.Timestamp); err != nil {
		return errors.New("field 'timestamp' must be valid RFC3339")
	}

	if e.EventID == "" {
		e.EventID = newEventID()
	}
	return nil
}

func newEventID() string {
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return fmt.Sprintf("evt-%d", time.Now().UnixNano())
	}
	return "evt-" + hex.EncodeToString(b[:])
}

// RabbitMQPublisher manages a durable RabbitMQ queue connection.
type RabbitMQPublisher struct {
	mu     sync.RWMutex
	url    string
	queue  string
	conn   *amqp.Connection
	ch     *amqp.Channel
	logger *slog.Logger
}

// NewRabbitMQPublisher connects to RabbitMQ with retry until context expires.
func NewRabbitMQPublisher(ctx context.Context, url, queue string, logger *slog.Logger) (*RabbitMQPublisher, error) {
	p := &RabbitMQPublisher{
		url:    url,
		queue:  queue,
		logger: logger,
	}

	backoff := time.Second
	const maxBackoff = 10 * time.Second

	for {
		if err := p.connect(); err == nil {
			return p, nil
		} else {
			logger.Warn("failed to connect to RabbitMQ, retrying", "error", err, "backoff", backoff.String())
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("connecting to RabbitMQ cancelled: %w", ctx.Err())
		case <-time.After(backoff):
			backoff = min(backoff*2, maxBackoff)
		}
	}
}

func (p *RabbitMQPublisher) connect() error {
	conn, err := amqp.Dial(p.url)
	if err != nil {
		return err
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return err
	}
	if _, err := ch.QueueDeclare(
		p.queue,
		true,  // durable
		false, // auto-delete
		false, // exclusive
		false, // no-wait
		nil,
	); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return err
	}

	p.mu.Lock()
	p.conn = conn
	p.ch = ch
	p.mu.Unlock()
	return nil
}

// Healthy reports whether the RabbitMQ connection and channel are open.
func (p *RabbitMQPublisher) Healthy() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.conn != nil && !p.conn.IsClosed() && p.ch != nil && !p.ch.IsClosed()
}

// Publish serializes and publishes a LogEvent to the configured queue.
func (p *RabbitMQPublisher) Publish(ctx context.Context, event LogEvent) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal log event: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.conn == nil || p.conn.IsClosed() || p.ch == nil || p.ch.IsClosed() {
		return errors.New("rabbitmq channel is not open")
	}

	pubCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	return p.ch.PublishWithContext(
		pubCtx,
		"",
		p.queue,
		false,
		false,
		amqp.Publishing{
			DeliveryMode: amqp.Persistent,
			ContentType:  "application/json",
			Timestamp:    time.Now().UTC(),
			Body:         body,
		},
	)
}

// Close releases RabbitMQ channel and connection resources.
func (p *RabbitMQPublisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	var errs []error
	if p.ch != nil && !p.ch.IsClosed() {
		if err := p.ch.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if p.conn != nil && !p.conn.IsClosed() {
		if err := p.conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// NewHTTPHandler creates the HTTP mux for /ingest and /healthz without API key auth.
func NewHTTPHandler(pub Publisher, queueName string, logger *slog.Logger) http.Handler {
	return NewHTTPHandlerWithAuth(pub, queueName, "", logger)
}

// NewHTTPHandlerWithAuth creates the HTTP mux for /ingest and /healthz with optional Bearer auth.
func NewHTTPHandlerWithAuth(pub Publisher, queueName, ingestAPIKey string, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	expectedKey := strings.TrimSpace(ingestAPIKey)

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !pub.Healthy() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"status":  "unhealthy",
				"service": "producer",
				"queue":   queueName,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "producer",
			"queue":   queueName,
		})
	})

	mux.HandleFunc("/ingest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}

		if expectedKey != "" {
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			const prefix = "Bearer "
			if !strings.HasPrefix(authHeader, prefix) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or invalid bearer token"})
				return
			}
			provided := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
			if subtle.ConstantTimeCompare([]byte(provided), []byte(expectedKey)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxIngestBodyBytes)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()

		var event LogEvent
		if err := dec.Decode(&event); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds maximum allowed size"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid JSON payload: %v", err)})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body must contain a single JSON object"})
			return
		}

		if err := event.ValidateAndNormalize(time.Now().UTC()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		if err := pub.Publish(r.Context(), event); err != nil {
			logger.Error("failed to publish ingested event", "event_id", event.EventID, "service", event.Service, "error", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "failed to enqueue log event"})
			return
		}

		logger.Info("ingested log event", "event_id", event.EventID, "service", event.Service, "env", event.Environment, "level", event.Level)
		writeJSON(w, http.StatusAccepted, map[string]string{
			"status":   "accepted",
			"event_id": event.EventID,
		})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type simulatedScenario struct {
	Service string
	Level   string
	Message string
}

var simulatedScenarios = []simulatedScenario{
	{Service: "auth-api", Level: "ERROR", Message: "Upstream connection refused on port 8443 after 3 retries"},
	{Service: "billing-worker", Level: "CRITICAL", Message: "PostgreSQL database deadlock detected on ledger_entries"},
	{Service: "search-cache", Level: "ERROR", Message: "Memory leak detected: heap usage exceeded 92% threshold"},
	{Service: "media-ingestor", Level: "ERROR", Message: "Disk usage at 96% on /var/log/app volume"},
	{Service: "checkout-service", Level: "INFO", Message: "Health check passed with p99 latency 18ms"},
	{Service: "payments-gateway", Level: "CRITICAL", Message: "Repeated unauthorized admin token signature failure detected"},
	{Service: "inventory-api", Level: "WARNING", Message: "Slow query warning: select took 1450ms"},
}

var simulatedEnvs = []string{"dev", "staging", "prod"}

// GenerateSimulatedEvent builds a realistic multi-service incident log event.
func GenerateSimulatedEvent(now time.Time) LogEvent {
	s := simulatedScenarios[rand.IntN(len(simulatedScenarios))]
	env := simulatedEnvs[rand.IntN(len(simulatedEnvs))]
	event := LogEvent{
		Service:     s.Service,
		Environment: env,
		Level:       s.Level,
		Message:     s.Message,
		Timestamp:   now.UTC().Format(time.RFC3339),
		EventID:     newEventID(),
	}
	return event
}

func runSimulator(ctx context.Context, pub Publisher, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	logger.Info("starting simulated log stream", "interval", interval.String())
	for {
		select {
		case <-ctx.Done():
			logger.Info("simulator stopped")
			return
		case now := <-ticker.C:
			event := GenerateSimulatedEvent(now)
			if err := pub.Publish(ctx, event); err != nil {
				logger.Error("failed to publish simulated event", "event_id", event.EventID, "error", err)
				continue
			}
			logger.Info("published simulated event",
				"event_id", event.EventID,
				"service", event.Service,
				"env", event.Environment,
				"level", event.Level,
			)
		}
	}
}

func loadConfig(modeFlag string) Config {
	interval := defaultSimulateInterval
	if raw := os.Getenv("SIMULATE_INTERVAL"); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			interval = parsed
		}
	}
	return Config{
		RabbitMQURL:      envOrDefault("RABBITMQ_URL", defaultRabbitMQURL),
		LogsQueue:        envOrDefault("LOGS_QUEUE", defaultLogsQueue),
		HTTPAddr:         envOrDefault("HTTP_ADDR", defaultHTTPAddr),
		IngestAPIKey:     strings.TrimSpace(os.Getenv("INGEST_API_KEY")),
		SimulateInterval: interval,
		Mode:             strings.ToLower(strings.TrimSpace(modeFlag)),
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	modeFlag := flag.String("mode", envOrDefault("PRODUCER_MODE", "both"), "Producer mode: http, simulate, or both")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := loadConfig(*modeFlag)

	if cfg.Mode != "http" && cfg.Mode != "simulate" && cfg.Mode != "both" {
		logger.Error("invalid --mode value; expected http, simulate, or both", "mode", cfg.Mode)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pub, err := NewRabbitMQPublisher(ctx, cfg.RabbitMQURL, cfg.LogsQueue, logger)
	if err != nil {
		logger.Error("producer startup failed", "error", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := pub.Close(); closeErr != nil {
			logger.Warn("error closing RabbitMQ publisher", "error", closeErr)
		}
	}()

	var wg sync.WaitGroup

	if cfg.Mode == "simulate" || cfg.Mode == "both" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runSimulator(ctx, pub, cfg.SimulateInterval, logger)
		}()
	}

	if cfg.Mode == "http" || cfg.Mode == "both" {
		srv := &http.Server{
			Addr:              cfg.HTTPAddr,
			Handler:           NewHTTPHandlerWithAuth(pub, cfg.LogsQueue, cfg.IngestAPIKey, logger),
			ReadHeaderTimeout: 5 * time.Second,
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("starting HTTP ingestion server", "addr", cfg.HTTPAddr, "queue", cfg.LogsQueue)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("HTTP server error", "error", err)
				stop()
			}
		}()

		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("HTTP server graceful shutdown error", "error", err)
		}
	} else {
		<-ctx.Done()
	}

	wg.Wait()
	logger.Info("producer shut down cleanly")
}
