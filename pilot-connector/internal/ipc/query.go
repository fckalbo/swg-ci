package ipc

import (
	"context"
	"encoding/json"
	"fmt"
)

// QueryHealth dials the agent pipe, sends health.get, and waits for the reply.
func QueryHealth(ctx context.Context) (HealthBody, error) {
	c, err := Dial(ctx, DefaultPipeName)
	if err != nil {
		return HealthBody{}, err
	}
	defer c.Close()

	ch := make(chan HealthBody, 1)
	c.OnNotify = func(msg Message) {
		if msg.Type != TypeHealth {
			return
		}
		var h HealthBody
		if json.Unmarshal(msg.Body, &h) != nil {
			return
		}
		select {
		case ch <- h:
		default:
		}
	}
	if err := c.Call(Message{Type: TypeHealthGet, ID: "cli-status"}); err != nil {
		return HealthBody{}, err
	}
	select {
	case h := <-ch:
		return h, nil
	case <-ctx.Done():
		return HealthBody{}, fmt.Errorf("health.get: %w", ctx.Err())
	}
}
