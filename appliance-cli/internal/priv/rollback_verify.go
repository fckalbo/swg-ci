package priv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// VerifyApplyRollback checks that live state matches the snapshot manifest entries.
func VerifyApplyRollback(entries []ManifestEntry) error {
	var issues []string
	for _, ent := range entries {
		switch ent.Kind {
		case SnapKindHostname:
			got, err := ReadLiveHostname()
			if err != nil || got != ent.Value {
				issues = append(issues, fmt.Sprintf("hostname is %q, expected %q", got, ent.Value))
			}
		case SnapKindTimezone:
			got, err := ReadLiveTimezone()
			if err != nil || got != ent.Value {
				issues = append(issues, fmt.Sprintf("timezone is %q, expected %q", got, ent.Value))
			}
		case SnapKindFile:
			if !WritableSnapshotPath(ent.Path) {
				continue
			}
			if ent.File == "" {
				if _, err := os.Stat(PathInRoot(ent.Path)); err == nil {
					issues = append(issues, fmt.Sprintf("file %s still present", ent.Path))
				} else if !os.IsNotExist(err) {
					issues = append(issues, ent.Path+": stat")
				}
				continue
			}
			want, err := ReadManifestBlob(ent.File)
			if err != nil {
				issues = append(issues, ent.Path+": snapshot missing")
				continue
			}
			got, err := os.ReadFile(PathInRoot(ent.Path))
			if err != nil || !bytes.Equal(got, want) {
				issues = append(issues, fmt.Sprintf("file %s differs from snapshot", ent.Path))
			}
		case SnapKindNetwork:
			if err := verifyNetworkSnapshot(ent); err != nil {
				issues = append(issues, err.Error())
			}
		}
	}
	if len(issues) == 0 {
		return nil
	}
	return fmt.Errorf("still changed: %s", strings.Join(issues, "; "))
}

func verifyNetworkSnapshot(ent ManifestEntry) error {
	if ent.File == "" || LiveRoot() != "/" {
		return nil
	}
	before, err := ReadManifestBlob(ent.File)
	if err != nil {
		return err
	}
	addrs, routes, err := ParseNetworkSnapshotBlob(before)
	if err != nil {
		return err
	}
	curAddr, err := Command(BinIP, "-j", "addr").Output()
	if err != nil {
		return err
	}
	added := extraAddrKeys(string(addrs), string(curAddr))
	if len(added) > 0 {
		return fmt.Errorf("network has addresses not in pre-apply snapshot: %s", strings.Join(added, ","))
	}
	curRoute, err := Command(BinIP, "-j", "route").Output()
	if err != nil {
		return err
	}
	extra := extraRouteKeys(string(routes), string(curRoute))
	if len(extra) > 0 {
		var parts []string
		for _, r := range extra {
			parts = append(parts, r.dst+" via "+r.via)
		}
		return fmt.Errorf("network has routes not in pre-apply snapshot: %s", strings.Join(parts, ","))
	}
	return nil
}

// ReconcileNetworkExtras removes addresses/routes not present in the pre-apply snapshot.
func ReconcileNetworkExtras(before []byte) error {
	if LiveRoot() != "/" || len(before) == 0 {
		return nil
	}
	addrs, routes, err := ParseNetworkSnapshotBlob(before)
	if err != nil {
		return err
	}
	curAddr, err := Command(BinIP, "-j", "addr").Output()
	if err != nil {
		return err
	}
	for _, key := range extraAddrKeys(string(addrs), string(curAddr)) {
		ifname, cidr, ok := strings.Cut(key, ":")
		if !ok {
			continue
		}
		_ = Command(BinIP, "addr", "del", cidr, "dev", ifname).Run()
	}
	curRoute, err := Command(BinIP, "-j", "route").Output()
	if err != nil {
		return err
	}
	for _, r := range extraRouteKeys(string(routes), string(curRoute)) {
		args := []string{"route", "del"}
		if r.dst != "" && r.dst != "default" {
			args = append(args, r.dst)
		} else if r.dst == "default" {
			args = append(args, "default")
		}
		if r.via != "" {
			args = append(args, "via", r.via)
		}
		if r.dev != "" {
			args = append(args, "dev", r.dev)
		}
		_ = Command(BinIP, args...).Run()
	}
	return nil
}

func extraAddrKeys(beforeJSON, afterJSON string) []string {
	before := addrSet(beforeJSON)
	after := addrSet(afterJSON)
	var out []string
	for k := range after {
		if !before[k] {
			out = append(out, k)
		}
	}
	return out
}

func addrSet(addrJSON string) map[string]bool {
	out := map[string]bool{}
	addrJSON = strings.TrimSpace(addrJSON)
	if addrJSON == "" {
		return out
	}
	var rows []map[string]any
	if json.Unmarshal([]byte(addrJSON), &rows) != nil {
		return out
	}
	for _, row := range rows {
		ifname, _ := row["ifname"].(string)
		addrInfo, _ := row["addr_info"].([]any)
		for _, ai := range addrInfo {
			m, _ := ai.(map[string]any)
			local, _ := m["local"].(string)
			prefix, _ := m["prefixlen"].(float64)
			if local == "" {
				continue
			}
			key := fmt.Sprintf("%s:%s/%d", ifname, local, int(prefix))
			out[key] = true
		}
	}
	return out
}

type routeKey struct {
	dst, via, dev string
}

func extraRouteKeys(beforeJSON, afterJSON string) []routeKey {
	b := routeSet(beforeJSON)
	a := routeSet(afterJSON)
	var out []routeKey
	for k, v := range a {
		if _, ok := b[k]; !ok {
			out = append(out, v)
		}
	}
	return out
}

func routeSet(routeJSON string) map[string]routeKey {
	out := map[string]routeKey{}
	routeJSON = strings.TrimSpace(routeJSON)
	if routeJSON == "" {
		return out
	}
	var rows []map[string]any
	if json.Unmarshal([]byte(routeJSON), &rows) != nil {
		return out
	}
	for _, row := range rows {
		dst, _ := row["dst"].(string)
		via, _ := row["gateway"].(string)
		dev, _ := row["dev"].(string)
		key := dst + "|" + via + "|" + dev
		out[key] = routeKey{dst: dst, via: via, dev: dev}
	}
	return out
}
