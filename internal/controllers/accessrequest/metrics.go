package accessrequest

import (
	"context"
	"fmt"
	"strconv"

	"go.opentelemetry.io/otel"
	otelattribute "go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/krateo-platformops/identity-lifecycle/internal/clients/idp"
)

// MetricEmailFailures counts the set-password emails Keycloak did not accept,
// by reason. Keycloak records no user event (SEND_EXECUTE_ACTIONS or
// SEND_ERROR) for an admin-triggered execute-actions email, success or
// failure: its only failure signal is the answer to the PUT (500 "Failed to
// send execute actions email" on an SMTP failure), so this counter is the one
// place an Alert can see a send fail. Served on :8080/metrics as
// krateo_accessrequest_email_failures_total{reason}.
const MetricEmailFailures = "krateo.accessrequest.email.failures"

// Reasons of MetricEmailFailures: http_<status> for an answer other than
// 204, no_answer when the request was sent and nothing came back (a
// transport error or a timeout), not_sent when it failed before the wire (no
// token, say).
const (
	emailReasonNoAnswer = "no_answer"
	emailReasonNotSent  = "not_sent"
)

type emailFailures struct{ c metric.Int64Counter }

// newEmailFailures registers the counter on mp (the global MeterProvider
// when nil).
func newEmailFailures(mp metric.MeterProvider) (*emailFailures, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	c, err := mp.Meter(tracerName).Int64Counter(MetricEmailFailures,
		metric.WithDescription("Set-password emails the identity provider did not accept (any answer but 204), by reason."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricEmailFailures, err)
	}
	return &emailFailures{c: c}, nil
}

func (f *emailFailures) add(ctx context.Context, reason string) {
	if f == nil {
		return
	}
	f.c.Add(ctx, 1, metric.WithAttributes(otelattribute.String("reason", reason)))
}

// emailFailureReason classifies a failed execute-actions email.
func emailFailureReason(w idp.Write) string {
	switch {
	case !w.Sent():
		return emailReasonNotSent
	case w.Status == 0:
		return emailReasonNoAnswer
	}
	return "http_" + strconv.Itoa(w.Status)
}
