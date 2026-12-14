package ipc

import (
	"bufio"
	"encoding/json"
	"net"
)

// Handler processes one inbound message and optionally returns a reply.
type Handler func(msg Message) (*Message, error)

// ServeConn runs the newline-JSON protocol on any net.Conn (named pipe or net.Pipe).
func ServeConn(conn net.Conn, h Handler) {
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var msg Message
		if json.Unmarshal(line, &msg) != nil {
			continue
		}
		if h == nil {
			continue
		}
		reply, err := h(msg)
		if err != nil {
			errBody, _ := json.Marshal(map[string]string{"error": err.Error()})
			_ = writeMsg(w, Message{Type: TypeError, ID: msg.ID, Body: errBody})
			continue
		}
		if reply != nil {
			if reply.ID == "" {
				reply.ID = msg.ID
			}
			_ = writeMsg(w, *reply)
		}
	}
}

func writeMsg(w *bufio.Writer, msg Message) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return err
	}
	return w.Flush()
}
