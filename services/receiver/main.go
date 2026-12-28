package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

const (
	defaultRabbitMQURL    = "amqp://guest:guest@localhost:5672/"
	defaultIncidentsQueue = "incidents_queue"
	defaultWebhookTimeout = 5 * time.Second
)

var validSeverities = map[string]struct{}{
	"LOW":      {},
	"MEDIUM":   {},
	"HIGH":     {},
	"CRITICAL": {},
}

// Config holds runtime settings for the incident receiver service.
type Config struct {
	RabbitMQURL     string
	IncidentsQueue  string
	AlertWebhookURL string
	WebhookTimeout  time.Duration
}

// IncidentEvent represents a processed incident published by the AI worker.
type IncidentEvent struct {
	IncidentID        string `json:"incident_id,omitempty"`
	Service           string `json:"service"`
	Environment       string `json:"environment"`
	Level             string `json:"level"`
	Severity          string `json:"severity"`
	OriginalLog       string `json:"original_log"`
	Diagnosis         string `json:"diagnosis"`
	Action            string `json:"action"`
	RemediationStatus string `json:"remediation_status"`
	DryRun            bool   `json:"dry_run"`
	Timestamp         string `json:"timestamp"`
}

// DeliveryAcker abstracts AMQP manual acknowledgement operations.
type DeliveryAcker interface {
	Ack(multiple bool) error
	Nack(multiple, requeue bool) error
}

// IncidentRouter parses, routes, and optionally dispatches incident webhooks.
type IncidentRouter struct {
	webhookURL string
	httpClient *http.Client
	logger     *slog.Logger
}

// NewIncidentRouter builds an IncidentRouter with bounded HTTP timeout and redirect disabled.
func NewIncidentRouter(webhookURL string, timeout time.Duration, logger *slog.Logger) *IncidentRouter {
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}
	return &IncidentRouter{
		webhookURL: strings.TrimSpace(webhookURL),
		httpClient: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("webhook redirects are disabled")
			},
		},
		logger: logger,
	}
}

func validateWebhookURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("unsupported webhook URL scheme %q", parsed.Scheme)
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return errors.New("webhook URL must include a host")
	}
	if host == "169.254.169.254" || host == "metadata.google.internal" || host == "fd00:ec2::254" {
		return fmt.Errorf("blocked cloud metadata webhook host %q", host)
	}
	return nil
}

// ParseIncident decodes and validates an IncidentEvent JSON payload.
func ParseIncident(body []byte) (IncidentEvent, error) {
	var incident IncidentEvent
	if err := json.Unmarshal(body, &incident); err != nil {
		return IncidentEvent{}, fmt.Errorf("decode incident JSON: %w", err)
	}

	incident.Severity = strings.ToUpper(strings.TrimSpace(incident.Severity))
	incident.Service = strings.TrimSpace(incident.Service)
	incident.Environment = strings.ToLower(strings.TrimSpace(incident.Environment))
	incident.OriginalLog = strings.TrimSpace(incident.OriginalLog)

	if _, ok := validSeverities[incident.Severity]; !ok {
		return IncidentEvent{}, fmt.Errorf("invalid severity %q", incident.Severity)
	}
	if incident.Service == "" {
		return IncidentEvent{}, errors.New("missing required field 'service'")
	}
	if incident.OriginalLog == "" {
		return IncidentEvent{}, errors.New("missing required field 'original_log'")
	}
	return incident, nil
}

// ShouldAlert returns true for severities that trigger outbound alerts.
func ShouldAlert(severity string) bool {
	s := strings.ToUpper(strings.TrimSpace(severity))
	return s == "HIGH" || s == "CRITICAL"
}

// SendWebhook posts the structured incident alert to ALERT_WEBHOOK_URL.
func (r *IncidentRouter) SendWebhook(ctx context.Context, incident IncidentEvent) error {
	if r.webhookURL == "" {
		return nil
	}
	if err := validateWebhookURL(r.webhookURL); err != nil {
		return err
	}

	payload, err := json.Marshal(incident)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.webhookURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "self-healing-cloud-agent-receiver/1.0")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook POST failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned non-2xx status: %d", resp.StatusCode)
	}
	return nil
}

// HandleDelivery processes a single queue delivery with manual ack/nack.
func (r *IncidentRouter) HandleDelivery(ctx context.Context, body []byte, acker DeliveryAcker) error {
	incident, err := ParseIncident(body)
	if err != nil {
		r.logger.Error("rejecting malformed incident payload", "error", err)
		if nackErr := acker.Nack(false, false); nackErr != nil {
			return fmt.Errorf("nack malformed payload: %w", nackErr)
		}
		return err
	}

	attrs := []any{
		"incident_id", incident.IncidentID,
		"service", incident.Service,
		"env", incident.Environment,
		"severity", incident.Severity,
		"action", incident.Action,
		"remediation_status", incident.RemediationStatus,
		"dry_run", incident.DryRun,
		"diagnosis", incident.Diagnosis,
	}

	switch incident.Severity {
	case "CRITICAL", "HIGH":
		r.logger.Error("high-severity incident alert", attrs...)
		if r.webhookURL != "" {
			if err := r.SendWebhook(ctx, incident); err != nil {
				r.logger.Error("alert webhook delivery failed; requeuing message", "error", err, "incident_id", incident.IncidentID)
				if nackErr := acker.Nack(false, true); nackErr != nil {
					return fmt.Errorf("nack after webhook failure: %w", nackErr)
				}
				return err
			}
			r.logger.Info("alert webhook delivered", "incident_id", incident.IncidentID, "severity", incident.Severity)
		}
	case "MEDIUM":
		r.logger.Warn("medium-severity incident recorded", attrs...)
	default:
		r.logger.Info("low-severity incident recorded", attrs...)
	}

	if err := acker.Ack(false); err != nil {
		return fmt.Errorf("ack delivery: %w", err)
	}
	return nil
}

func dialWithRetry(ctx context.Context, url string, logger *slog.Logger) (*amqp.Connection, error) {
	backoff := time.Second
	const maxBackoff = 10 * time.Second

	for {
		conn, err := amqp.Dial(url)
		if err == nil {
			return conn, nil
		}
		logger.Warn("failed to connect to RabbitMQ, retrying", "error", err, "backoff", backoff.String())

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("connecting to RabbitMQ cancelled: %w", ctx.Err())
		case <-time.After(backoff):
			backoff = min(backoff*2, maxBackoff)
		}
	}
}

func loadConfig() Config {
	timeout := defaultWebhookTimeout
	if raw := os.Getenv("WEBHOOK_TIMEOUT"); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			timeout = parsed
		}
	}
	return Config{
		RabbitMQURL:     envOrDefault("RABBITMQ_URL", defaultRabbitMQURL),
		IncidentsQueue:  envOrDefault("INCIDENTS_QUEUE", defaultIncidentsQueue),
		AlertWebhookURL: strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL")),
		WebhookTimeout:  timeout,
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := loadConfig()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	conn, err := dialWithRetry(ctx, cfg.RabbitMQURL, logger)
	if err != nil {
		logger.Error("receiver startup failed", "error", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			logger.Warn("error closing RabbitMQ connection", "error", closeErr)
		}
	}()

	ch, err := conn.Channel()
	if err != nil {
		logger.Error("failed to open RabbitMQ channel", "error", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := ch.Close(); closeErr != nil {
			logger.Warn("error closing RabbitMQ channel", "error", closeErr)
		}
	}()

	if _, err := ch.QueueDeclare(
		cfg.IncidentsQueue,
		true,  // durable
		false, // auto-delete
		false, // exclusive
		false, // no-wait
		nil,
	); err != nil {
		logger.Error("failed to declare incidents queue", "queue", cfg.IncidentsQueue, "error", err)
		os.Exit(1)
	}

	if err := ch.Qos(1, 0, false); err != nil {
		logger.Error("failed to set channel QoS", "error", err)
		os.Exit(1)
	}

	const consumerTag = "aiops-incident-receiver"
	deliveries, err := ch.Consume(
		cfg.IncidentsQueue,
		consumerTag,
		false, // manual ack/nack
		false,
		false,
		false,
		nil,
	)
	if err != nil {
		logger.Error("failed to register RabbitMQ consumer", "error", err)
		os.Exit(1)
	}

	router := NewIncidentRouter(cfg.AlertWebhookURL, cfg.WebhookTimeout, logger)
	logger.Info("incident receiver started", "queue", cfg.IncidentsQueue, "webhook_enabled", cfg.AlertWebhookURL != "")

	for {
		select {
		case <-ctx.Done():
			logger.Info("shutdown signal received; cancelling consumer")
			if err := ch.Cancel(consumerTag, false); err != nil {
				logger.Warn("error cancelling consumer", "error", err)
			}
			logger.Info("receiver shut down cleanly")
			return
		case delivery, ok := <-deliveries:
			if !ok {
				logger.Warn("RabbitMQ delivery channel closed")
				return
			}
			msgCtx, cancel := context.WithTimeout(ctx, cfg.WebhookTimeout+2*time.Second)
			_ = router.HandleDelivery(msgCtx, delivery.Body, delivery)
			cancel()
		}
	}
}
