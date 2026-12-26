package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// ActivityEventsPath is the endpoint activity sensor's route (W7 AS-4, contract v1). The appliance
// answers it on the TLS control-plane listener only.
const ActivityEventsPath = "/pilot/activity/events"

// errActivityNotHTTPS: activity rows never travel over plain HTTP (never :8010).
var errActivityNotHTTPS = errors.New("activity events: the control-plane address is not HTTPS; not sent")

// PostActivityEvents posts one batch. It refuses before any request when the control-plane address
// is not HTTPS. A refused answer comes back as *domain.ActivityPostError (403 ACTIVITY_OFF, 429
// with its Retry-After, 422, ...).
func (c *Client) PostActivityEvents(ctx context.Context, deviceToken string, batch domain.ActivityBatch) (domain.ActivityAnswer, error) {
	var ans domain.ActivityAnswer
	if c == nil || c.HTTP == nil {
		return ans, fmt.Errorf("no http client")
	}
	if !c.https() {
		return ans, errActivityNotHTTPS
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return ans, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+ActivityEventsPath, bytes.NewReader(body))
	if err != nil {
		return ans, err
	}
	req.Header.Set("Content-Type", "application/json")
	if deviceToken != "" {
		req.Header.Set("Authorization", "Bearer "+deviceToken)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ans, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ans, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		pe := &domain.ActivityPostError{Status: resp.StatusCode, Code: activityCode(raw)}
		if resp.StatusCode == http.StatusTooManyRequests {
			pe.RetryAfter = retryAfter(resp.Header.Get("Retry-After"))
		}
		return ans, pe
	}
	if err := json.Unmarshal(raw, &ans); err != nil {
		return domain.ActivityAnswer{}, fmt.Errorf("activity events: answer: %w", err)
	}
	return ans, nil
}

// activityCode reads {"code": ...} or FastAPI's {"detail": {"code": ...}}.
func activityCode(raw []byte) string {
	var body struct {
		Code   string          `json:"code"`
		Detail json.RawMessage `json:"detail"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	if body.Code != "" {
		return body.Code
	}
	var detail struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body.Detail, &detail) == nil {
		return detail.Code
	}
	return ""
}

// retryAfter reads Retry-After in seconds; without a usable value the agent waits a minute.
func retryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
		if n > 3600 {
			n = 3600
		}
		return time.Duration(n) * time.Second
	}
	return time.Minute
}
