package tray

import (
	"fmt"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/decision"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// checkJustifyReply applies the agent's own cleaning (decision.SanitizeJustification) to the
// reason typed in the tray dialog before it goes to the service. An approved reason that is
// shorter than the floor once cleaned would be denied by the service without a word to the user,
// so it is refused here with a message the dialog shows (review P4). A deny carries no reason.
func checkJustifyReply(resp ipc.JustifyResp) (ipc.JustifyResp, string) {
	if !resp.Approved {
		resp.Justification = ""
		return resp, ""
	}
	resp.Justification = decision.SanitizeJustification(resp.Justification)
	if len([]rune(resp.Justification)) < decision.MinJustificationRunes {
		return resp, fmt.Sprintf(
			"Your reason is too short: type at least %d letters or digits (line breaks and hidden characters do not count), or deny.",
			decision.MinJustificationRunes,
		)
	}
	return resp, ""
}
