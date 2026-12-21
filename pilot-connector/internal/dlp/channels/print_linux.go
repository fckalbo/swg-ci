//go:build linux

package channels

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7-LINUX L5 item 2 (parity row 13): printing, detect and flag only.
//
// Windows polls each local printer's queue (EnumJobs) every 3 s from the tray. Linux asks the
// local cupsd every 3 s from the service, with one IPP Get-Jobs (which-jobs=all) over its Unix
// socket: every user's jobs, and the finished ones too (cupsd keeps a job history), so a job
// that printed between two polls is still seen. The jobs present at the first poll are the
// baseline and are not reported. Each new job gives the Windows event: dest_class "print",
// dest_label the printer, path and file_name the document name, action "open"; local_user is
// the job's originating user (cupsd's, not the agent's).
//
// Not seen, and said so (dlp_print:unsupported_<reason>):
//   - no local cupsd (unsupported_no_cups);
//   - /etc/cups/client.conf sends this PC's jobs to another CUPS server
//     (unsupported_remote_cups_server).
//
// Not seen and not detectable from here (Lab L / release notes): a user's own ~/.cups/client.conf
// or CUPS_SERVER pointing at a remote server, and programs that talk to a network printer
// directly (IPP, port 9100) without the local cupsd.

const (
	defaultCUPSSocket     = "/run/cups/cups.sock"
	defaultCUPSClientConf = "/etc/cups/client.conf"
	cupsTimeout           = 5 * time.Second
)

// ippJob is one job of a Get-Jobs reply.
type ippJob struct {
	ID         int
	Name       string
	User       string
	PrinterURI string
}

// PrintWatcher polls the local cupsd for new jobs.
type PrintWatcher struct {
	OnEvent func(dlp.Event)
	// Enabled says whether DLP visibility asks for the print channel now (nil: always). While it
	// is off, cupsd is not asked and the baseline is dropped.
	Enabled func() bool

	socket     string
	clientConf string
	every      time.Duration
	getJobs    func(ctx context.Context, socket string) ([]ippJob, error)

	seen      map[int]bool
	baselined bool
}

func NewPrintWatcher(on func(dlp.Event)) *PrintWatcher {
	return &PrintWatcher{
		OnEvent:    on,
		socket:     defaultCUPSSocket,
		clientConf: defaultCUPSClientConf,
		every:      3 * time.Second,
		getJobs:    ippGetJobs,
	}
}

func (w *PrintWatcher) Run(ctx context.Context) {
	t := time.NewTicker(w.every)
	defer t.Stop()
	w.poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.poll(ctx)
		}
	}
}

func (w *PrintWatcher) poll(ctx context.Context) {
	if w.Enabled != nil && !w.Enabled() {
		w.seen, w.baselined = nil, false
		return
	}
	socket := w.socket
	remote, local := cupsServer(w.clientConf)
	if local != "" {
		socket = local
	}
	if st, err := os.Stat(socket); err != nil || st.Mode()&os.ModeSocket == 0 {
		if remote {
			SetStatus(ChannelPrint, "unsupported_remote_cups_server")
		} else {
			SetStatus(ChannelPrint, "unsupported_no_cups")
		}
		return
	}
	jobs, err := w.getJobs(ctx, socket)
	if err != nil {
		if ctx.Err() == nil {
			SetStatus(ChannelPrint, ippErrorStatus(err))
		}
		return
	}
	if remote {
		SetStatus(ChannelPrint, "unsupported_remote_cups_server")
	} else {
		SetStatus(ChannelPrint, StatusOn)
	}
	current := make(map[int]bool, len(jobs))
	for _, j := range jobs {
		current[j.ID] = true
		if !w.baselined || w.seen[j.ID] {
			continue
		}
		if w.OnEvent != nil {
			w.OnEvent(printEvent(j))
		}
	}
	w.seen, w.baselined = current, true
}

func printEvent(j ippJob) dlp.Event {
	doc := j.Name
	if doc == "" {
		doc = "print-job" // as Windows when the document has no name
	}
	return dlp.Event{
		CorrelationID: dlp.NewCorrelationID(),
		Path:          doc,
		FileName:      doc,
		DestClass:     domain.DestPrint,
		DestLabel:     path.Base(strings.TrimRight(j.PrinterURI, "/")),
		Action:        "open",
		OccurredAt:    time.Now().UTC().Format(time.RFC3339),
		LocalUser:     j.User,
	}
}

// cupsServer reads client.conf's ServerName: remote is true when it names another host; local is
// a socket path it names instead of the default.
func cupsServer(conf string) (remote bool, local string) {
	raw, err := os.ReadFile(conf)
	if err != nil {
		return false, ""
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !strings.EqualFold(f[0], "ServerName") {
			continue
		}
		v := f[1]
		if strings.HasPrefix(v, "/") {
			return false, v
		}
		host := v
		if h, _, err := net.SplitHostPort(v); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		switch strings.ToLower(host) {
		case "localhost", "127.0.0.1", "::1":
			return false, ""
		}
		return true, ""
	}
	return false, ""
}

// --- IPP Get-Jobs over cupsd's Unix socket ---

type ippStatusError struct{ code uint16 }

func (e ippStatusError) Error() string { return fmt.Sprintf("IPP status 0x%04x", e.code) }

type cupsHTTPError struct{ code int }

func (e cupsHTTPError) Error() string { return fmt.Sprintf("cupsd HTTP %d", e.code) }

var errIPPMalformed = errors.New("malformed IPP reply")

func ippErrorStatus(err error) string {
	var se ippStatusError
	var he cupsHTTPError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("error_ipp_0x%04x", se.code)
	case errors.As(err, &he):
		return fmt.Sprintf("error_cups_http_%d", he.code)
	case errors.Is(err, errIPPMalformed):
		return "error_ipp_malformed"
	}
	return "error_cups_unreachable"
}

func ippGetJobs(ctx context.Context, socket string) ([]ippJob, error) {
	ctx, cancel := context.WithTimeout(ctx, cupsTimeout)
	defer cancel()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/", bytes.NewReader(encodeGetJobs(1)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ipp")
	// cupsd checks this name against the socket's peer uid (root may name itself): with it the
	// job names and users are not hidden as private values.
	req.Header.Set("Authorization", "PeerCred "+requestingUser())
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, cupsHTTPError{resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return decodeGetJobs(body)
}

func requestingUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "root"
}

const (
	ippTagOperation = 0x01
	ippTagJob       = 0x02
	ippTagEnd       = 0x03
	ippTagInteger   = 0x21
	ippTagEnum      = 0x23
	ippTagTextLang  = 0x35
	ippTagNameLang  = 0x36
	ippTagText      = 0x41
	ippTagName      = 0x42
	ippTagKeyword   = 0x44
	ippTagURI       = 0x45
	ippTagCharset   = 0x47
	ippTagLanguage  = 0x48
	ippOpGetJobs    = 0x000A
)

func encodeGetJobs(requestID uint32) []byte {
	var b bytes.Buffer
	b.Write([]byte{2, 0}) // IPP 2.0
	_ = binary.Write(&b, binary.BigEndian, uint16(ippOpGetJobs))
	_ = binary.Write(&b, binary.BigEndian, requestID)
	b.WriteByte(ippTagOperation)
	attr := func(tag byte, name, value string) {
		b.WriteByte(tag)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(name)))
		b.WriteString(name)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(value)))
		b.WriteString(value)
	}
	attr(ippTagCharset, "attributes-charset", "utf-8")
	attr(ippTagLanguage, "attributes-natural-language", "en")
	attr(ippTagURI, "printer-uri", "ipp://localhost/")
	attr(ippTagName, "requesting-user-name", requestingUser())
	attr(ippTagKeyword, "which-jobs", "all")
	for i, a := range []string{"job-id", "job-name", "job-originating-user-name", "job-printer-uri"} {
		name := ""
		if i == 0 {
			name = "requested-attributes"
		}
		attr(ippTagKeyword, name, a)
	}
	b.WriteByte(ippTagEnd)
	return b.Bytes()
}

// decodeGetJobs reads the jobs of a Get-Jobs reply (RFC 8010 encoding).
func decodeGetJobs(raw []byte) ([]ippJob, error) {
	if len(raw) < 9 {
		return nil, errIPPMalformed
	}
	if status := binary.BigEndian.Uint16(raw[2:4]); status >= 0x0100 {
		return nil, ippStatusError{status}
	}
	var jobs []ippJob
	var cur *ippJob
	last := ""
	for i := 8; i < len(raw); {
		tag := raw[i]
		i++
		if tag < 0x10 { // a delimiter
			if cur != nil {
				jobs = append(jobs, *cur)
				cur = nil
			}
			if tag == ippTagEnd {
				return jobs, nil
			}
			if tag == ippTagJob {
				cur = &ippJob{}
			}
			continue
		}
		if i+2 > len(raw) {
			return nil, errIPPMalformed
		}
		nl := int(binary.BigEndian.Uint16(raw[i:]))
		i += 2
		if i+nl+2 > len(raw) {
			return nil, errIPPMalformed
		}
		name := string(raw[i : i+nl])
		i += nl
		vl := int(binary.BigEndian.Uint16(raw[i:]))
		i += 2
		if i+vl > len(raw) {
			return nil, errIPPMalformed
		}
		val := raw[i : i+vl]
		i += vl
		if name == "" {
			name = last // an additional value of the same attribute
		} else {
			last = name
		}
		if cur == nil {
			continue
		}
		switch tag {
		case ippTagInteger, ippTagEnum:
			if name == "job-id" && len(val) == 4 {
				cur.ID = int(int32(binary.BigEndian.Uint32(val)))
			}
		case ippTagName, ippTagText, ippTagURI, ippTagNameLang, ippTagTextLang:
			s, ok := ippString(tag, val)
			if !ok {
				return nil, errIPPMalformed
			}
			switch name {
			case "job-name":
				cur.Name = s
			case "job-originating-user-name":
				cur.User = s
			case "job-printer-uri":
				cur.PrinterURI = s
			}
		}
	}
	return nil, errIPPMalformed // no end-of-attributes tag
}

func ippString(tag byte, val []byte) (string, bool) {
	if tag != ippTagNameLang && tag != ippTagTextLang {
		return string(val), true
	}
	// nameWithLanguage: language length, language, text length, text.
	if len(val) < 2 {
		return "", false
	}
	ll := int(binary.BigEndian.Uint16(val))
	if len(val) < 2+ll+2 {
		return "", false
	}
	tl := int(binary.BigEndian.Uint16(val[2+ll:]))
	if len(val) < 4+ll+tl {
		return "", false
	}
	return string(val[4+ll : 4+ll+tl]), true
}
