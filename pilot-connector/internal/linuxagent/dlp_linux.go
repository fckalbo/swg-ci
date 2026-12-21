//go:build linux

package linuxagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7-LINUX L5 (parity row 13): the service side of the Linux DLP channels.
//   - The removable-drive channel runs in the shared DLP hub, as on Windows (StartSensors).
//   - The print channel runs here, in the service (cupsd answers root for every user's jobs),
//     while desired state's DLP visibility asks for it; its events take the path of the
//     Windows tray's dlp.event (IngestSessionEvent).
//   - The clipboard channel runs in the user's session helper (L4): its "dlp.event" and its
//     "dlp.channel.status" reach the service on the socket, tied to the kernel's uid of the
//     sender: the event's local_user is that uid's name, whatever the body says.
//   - The ack and heartbeat carry each channel's status code (channels.Codes).

var dlpIngest struct {
	sync.Mutex
	fn func(dlp.Event)
}

func setDLPIngest(fn func(dlp.Event)) {
	dlpIngest.Lock()
	dlpIngest.fn = fn
	dlpIngest.Unlock()
}

// registerDLPSocketTypes runs before the service builds its socket server.
func registerDLPSocketTypes() {
	ipc.RegisterPeerHandler(ipc.TypeDLPChannelStatus, handleDLPChannelStatus)
	ipc.RegisterPeerHandler(ipc.TypeDLPEvent, handleSessionDLPEvent)
}

var okBody = json.RawMessage(`{"ok":true}`)

func handleDLPChannelStatus(peer ipc.Peer, msg ipc.Message) (*ipc.Message, error) {
	var b ipc.DLPChannelStatus
	if err := json.Unmarshal(msg.Body, &b); err != nil {
		return nil, fmt.Errorf("dlp.channel.status: bad body")
	}
	if err := channels.ReportSessionStatus(peer.UID, b.Channel, b.Status, time.Now()); err != nil {
		return nil, err
	}
	return &ipc.Message{Type: ipc.TypeStatus, Body: okBody}, nil
}

// lookupUID names a uid (uid:<n> when the passwd database does not know it).
var lookupUID = func(uid uint32) string {
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid:" + strconv.FormatUint(uint64(uid), 10)
}

func handleSessionDLPEvent(peer ipc.Peer, msg ipc.Message) (*ipc.Message, error) {
	var ev dlp.Event
	if err := json.Unmarshal(msg.Body, &ev); err != nil {
		return nil, err
	}
	if peer.UID != 0 {
		ev.LocalUser = lookupUID(peer.UID)
	}
	dlpIngest.Lock()
	fn := dlpIngest.fn
	dlpIngest.Unlock()
	if fn != nil {
		fn(ev)
	}
	return &ipc.Message{Type: ipc.TypeStatus, Body: okBody}, nil
}

// dlpCodes are the DLP channel codes for the ack and heartbeat.
func dlpCodes(d domain.DesiredState) []string {
	return channels.Codes(d.DLP, time.Now())
}

// startPrintChannel polls the local cupsd while DLP visibility asks for print.
func startPrintChannel(ctx context.Context, ingest func(dlp.Event), desired func() domain.DesiredState) {
	pw := channels.NewPrintWatcher(ingest)
	pw.Enabled = func() bool {
		d := desired()
		return d.DLP.Visibility && channels.ChannelEnabled(d.DLP, domain.DestPrint)
	}
	go pw.Run(ctx)
}
