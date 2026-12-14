package identity

import (
	"context"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

func TestSaveSwapKeepsDeviceID(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	id := ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-old", Server: "http://192.168.122.79:8010"}
	if err := s.Save(ctx, id); err != nil {
		t.Fatal(err)
	}
	id.DeviceToken = "tok-new"
	if err := s.Save(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceID != "dev-1" || got.DeviceToken != "tok-new" {
		t.Fatalf("got %+v", got)
	}
}

func TestSaveCACertPathKeepsIdentityToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	if err := s.Save(ctx, ports.Identity{
		DeviceID:    "dev-1",
		DeviceToken: "tok-keep",
		Server:      "https://192.0.2.9:8443",
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCACertPath("C:\\ProgramData\\AI-SWG\\pilot\\appliance-ca.crt"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceID != "dev-1" || got.DeviceToken != "tok-keep" {
		t.Fatalf("enrollment wiped after SaveCACertPath: %+v", got)
	}
	if got.Server != "https://192.0.2.9:8443" {
		t.Fatalf("server wiped: %+v", got)
	}
	if got.CACertPath == "" {
		t.Fatal("expected ca_cert_path to persist on identity load")
	}
}

func TestSetServerKeepsToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetServer(ctx, "http://192.0.2.9:8443/"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceToken != "tok" || got.DeviceID != "dev-1" {
		t.Fatalf("token/id dropped: %+v", got)
	}
	if got.Server != "http://192.0.2.9:8443" {
		t.Fatalf("server=%s", got.Server)
	}
}
