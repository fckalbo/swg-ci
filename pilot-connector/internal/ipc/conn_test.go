package ipc

import (
	"bufio"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestServeConnHealthGet(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	h := func(msg Message) (*Message, error) {
		if msg.Type != TypeHealthGet {
			t.Errorf("type=%s", msg.Type)
		}
		body, _ := json.Marshal(HealthBody{BrowserOK: true, LastHeartbeat: "now"})
		return &Message{Type: TypeHealth, ID: msg.ID, Body: body}, nil
	}
	go ServeConn(a, h)
	if _, err := b.Write(append([]byte(`{"type":"health.get","id":"h1"}`), '\n')); err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(b).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var got Message
	if json.Unmarshal(line, &got) != nil || got.Type != TypeHealth || got.ID != "h1" {
		t.Fatalf("got %+v", got)
	}
	var hb HealthBody
	if json.Unmarshal(got.Body, &hb) != nil || !hb.BrowserOK {
		t.Fatalf("body %+v", hb)
	}
}
