package diagnostics

// Version is the SWG Agent build label shown in the troubleshooting window and used for
// F-117 self-downgrade refusal. Packaging stamps the real version via:
//
//	go build -ldflags "-X github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/diagnostics.Version=…"
//
// Default remains the lab label when ldflags are omitted.
var Version = "1.0.0-lab"
