package decision

import (
	"context"
	"log"
	"strings"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// PromptFunc asks the interactive session for justification (via IPC/tray).
type PromptFunc func(ctx context.Context, req JustifyRequest) (JustifyResponse, error)

type JustifyRequest struct {
	CorrelationID string
	Path          string
	DestClass     string
	PolicyAction  string
	Message       string
}

type JustifyResponse struct {
	Justification string
	Approved      bool
	Method        string
}

// Applied records how a decision was handled locally.
type Applied struct {
	CorrelationID string
	Action        string // allow|log|block|justify|encrypt|watermark
	Blocked       bool
	Justified     bool
	Note          string
}

// Runtime applies control-plane decisions and offline matrix fallbacks.
type Runtime struct {
	mu     sync.Mutex
	Prompt PromptFunc
	// PendingJustify tracks correl IDs awaiting user response.
	Pending map[string]chan JustifyResponse
}

func New(prompt PromptFunc) *Runtime {
	return &Runtime{
		Prompt:  prompt,
		Pending: map[string]chan JustifyResponse{},
	}
}

// ApplyDecisions processes decisions[] from POST /pilot/dlp/events.
func (r *Runtime) ApplyDecisions(ctx context.Context, decisions []domain.DLPDecision, enforce bool) []Applied {
	out := make([]Applied, 0, len(decisions))
	for _, d := range decisions {
		out = append(out, r.applyOne(ctx, d, enforce))
	}
	return out
}

func (r *Runtime) applyOne(ctx context.Context, d domain.DLPDecision, enforce bool) Applied {
	a := Applied{CorrelationID: d.CorrelationID, Action: d.PolicyAction}
	action := strings.ToLower(d.PolicyAction)
	verdict := strings.ToLower(d.Verdict)

	if !enforce {
		a.Note = "visibility_only"
		return a
	}

	switch {
	case verdict == "block" || action == "block":
		a.Blocked = true
		a.Note = "blocked"
		log.Printf("dlp decision BLOCK corr=%s sens=%s", d.CorrelationID, d.SensitivityClass)
	case action == "justify":
		if r.Prompt != nil {
			resp, err := r.Prompt(ctx, JustifyRequest{
				CorrelationID: d.CorrelationID,
				PolicyAction:  action,
				Message:       "Sensitive transfer requires business justification",
			})
			if err != nil {
				a.Blocked = true
				a.Note = "justify_prompt_failed:" + err.Error()
				break
			}
			if strings.EqualFold(resp.Method, "auto_unattended") {
				a.Justified = false
				a.Blocked = true
				a.Note = "auto_unattended"
				break
			}
			a.Justified = resp.Approved && resp.Justification != ""
			if !a.Justified {
				a.Blocked = true
				a.Note = "justify_denied"
			} else {
				a.Note = "justified"
			}
		} else {
			a.Blocked = true
			a.Note = "justify_no_ui"
		}
	case action == "encrypt":
		a.Note = "encrypt_to_usb_required"
		log.Printf("dlp decision ENCRYPT corr=%s (wrap file before USB copy)", d.CorrelationID)
	case action == "watermark":
		a.Note = "watermark_stamp"
		log.Printf("dlp decision WATERMARK corr=%s", d.CorrelationID)
	default:
		a.Note = "allow_or_log"
	}
	return a
}

// LocalAction maps a local apply result to POST /pilot/dlp/decision-outcomes local_action.
func LocalAction(a Applied) string {
	if a.Justified {
		return "justified"
	}
	if a.Blocked || strings.EqualFold(a.Note, "auto_unattended") {
		return "blocked"
	}
	if a.Note == "visibility_only" {
		return "spooled"
	}
	return "allowed"
}

// LocalMatrixAction evaluates offline when the appliance is unreachable.
// matrix keys look like sensitivity class → channel → action (loose map from desired-state).
func LocalMatrixAction(matrix map[string]any, sensitivity, channel string, enforce bool) string {
	if !enforce {
		return "log"
	}
	if matrix == nil {
		// Safe default: log Confidential+, allow Public.
		switch sensitivity {
		case "Restricted":
			return "block"
		case "Confidential":
			return "justify"
		default:
			return "log"
		}
	}
	// Try nested matrix[sensitivity][channel] or matrix[sensitivity].
	if sens, ok := matrix[sensitivity].(map[string]any); ok {
		if v, ok := sens[channel].(string); ok && v != "" {
			return v
		}
		if v, ok := sens["endpoint"].(string); ok && v != "" {
			return v
		}
	}
	if v, ok := matrix[sensitivity].(string); ok {
		return v
	}
	return "log"
}
