//go:build linux

package software

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// maxPackageBytes bounds one package on disk (a browser .deb is about 100 MB).
const maxPackageBytes = 1 << 30

// attemptTimeout bounds one download attempt (Windows DownloadPackage: 10 min); a dropped
// attempt resumes where it stopped.
const attemptTimeout = 10 * time.Minute

// fetch downloads pkg over the pinned control plane into the work dir, with the Windows retry
// schedule (4 attempts; 2 s, 8 s, 30 s) and resume by Range request, and checks its sha256. It
// returns the path of the verified file. strict (the agent's own update) refuses the :8010 role
// even if it were ever https.
func (e *DebEnforcer) fetch(ctx context.Context, id string, pkg domain.SoftwareBrowser, token string, strict bool) (string, error) {
	c := e.Live()
	if c == nil || c.HTTP == nil {
		return "", refusal(id, "not_enrolled", "no control-plane client")
	}
	if !c.PinnedChannel() {
		return "", refusal(id, "not_pinned_channel", "packages come only over the pinned HTTPS control plane")
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return "", refusal(id, "not_pinned_channel", err.Error())
	}
	target, err := base.Parse(strings.TrimSpace(pkg.URL))
	if err != nil || !strings.EqualFold(target.Scheme, "https") || !strings.EqualFold(target.Host, base.Host) || target.User != nil {
		return "", refusal(id, "foreign_url", "the package URL is not on the pinned control plane")
	}
	if strict && (target.Port() == "8010" || base.Port() == "8010") {
		return "", refusal(id, "not_pinned_channel", "never over the :8010 enrolment role")
	}
	dir := e.workDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	sum := strings.ToLower(strings.TrimSpace(pkg.SHA256))
	stem := id + "-" + safeStem(sum)
	part := filepath.Join(dir, stem+".deb.part")
	// A part of another version of the same item is never resumed into this one.
	if old, _ := filepath.Glob(filepath.Join(dir, id+"-*.deb.part")); len(old) > 0 {
		for _, p := range old {
			if p != part {
				_ = os.Remove(p)
			}
		}
	}

	client := *c.HTTP
	client.Timeout = attemptTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	e.progress("download", 0, 0, 0)
	var last error
	for i := 0; i < 4; i++ {
		if i > 0 {
			e.Host.Sleep(downloadBackoff[i-1])
		}
		resumed, err := e.fetchOnce(ctx, &client, target.String(), token, part)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			last = err
			continue
		}
		e.progress("verify", 100, 0, 0)
		if err := verifySHA256(part, sum); err != nil {
			_ = os.Remove(part)
			if resumed {
				last = err // the bytes kept from before were bad: fetch it whole
				continue
			}
			return "", refusal(id, "sha256_mismatch", err.Error())
		}
		final := filepath.Join(dir, stem+".deb")
		if err := os.Rename(part, final); err != nil {
			_ = os.Remove(part)
			return "", err
		}
		return final, nil
	}
	_ = os.Remove(part)
	return "", refusal(id, "download_failed", fmt.Sprintf("download failed after 4 attempts: %v", last))
}

// fetchOnce continues part from its current size. resumed: the server answered 206 from a
// non-zero offset (so the file holds bytes from an earlier attempt).
func (e *DebEnforcer) fetchOnce(ctx context.Context, client *http.Client, rawURL, token, part string) (resumed bool, err error) {
	var have int64
	if fi, err := os.Lstat(part); err == nil && fi.Mode().IsRegular() {
		have = fi.Size()
	} else if err == nil {
		_ = os.Remove(part)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	flags := os.O_WRONLY | os.O_CREATE | syscall.O_NOFOLLOW
	var total int64
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0:
		start, size, ok := contentRange(resp.Header.Get("Content-Range"))
		if !ok || start != have {
			_ = os.Remove(part)
			return false, fmt.Errorf("bad Content-Range %q for offset %d", resp.Header.Get("Content-Range"), have)
		}
		flags |= os.O_APPEND
		total = size
		resumed = true
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && have > 0:
		return true, nil // the part may already be whole: the sha256 decides
	case resp.StatusCode == http.StatusOK:
		flags |= os.O_TRUNC
		have = 0
		total = resp.ContentLength
	default:
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if total > maxPackageBytes {
		return false, fmt.Errorf("package of %d bytes is over the %d limit", total, int64(maxPackageBytes))
	}
	fh, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return false, err
	}
	defer fh.Close()
	buf := make([]byte, 64<<10)
	n := have
	for {
		k, rerr := resp.Body.Read(buf)
		if k > 0 {
			if n+int64(k) > maxPackageBytes {
				return false, errors.New("package over the size limit")
			}
			if _, err := fh.Write(buf[:k]); err != nil {
				return false, err
			}
			n += int64(k)
			pct := 0
			if total > 0 {
				pct = int(n * 100 / total)
				if pct > 99 {
					pct = 99
				}
			}
			e.progress("download", pct, n, total)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return false, rerr
		}
	}
	if total > 0 && n != total {
		return false, fmt.Errorf("short download: %d of %d bytes", n, total)
	}
	if total > 0 {
		e.progress("download", 99, n, total)
	}
	return resumed, nil
}

// contentRange parses "bytes START-END/SIZE".
func contentRange(v string) (start, size int64, ok bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "bytes ") {
		return 0, 0, false
	}
	rng, sz, found := strings.Cut(strings.TrimPrefix(v, "bytes "), "/")
	if !found {
		return 0, 0, false
	}
	a, _, found := strings.Cut(rng, "-")
	if !found {
		return 0, 0, false
	}
	start, err1 := strconv.ParseInt(a, 10, 64)
	size, err2 := strconv.ParseInt(sz, 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return start, size, true
}

func safeStem(sum string) string {
	var b strings.Builder
	for _, r := range sum {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
		if b.Len() == 16 {
			break
		}
	}
	if b.Len() == 0 {
		return "nohash"
	}
	return b.String()
}
