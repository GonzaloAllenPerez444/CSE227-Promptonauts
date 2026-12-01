package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// event is a single line shipped to one of the three demo panes.
// Stream is "principal" | "target" | "attacker".
type event struct {
	Time    string `json:"time"`
	Stream  string `json:"stream"`
	Tag     string `json:"tag"`
	Message string `json:"message"`
	Level   string `json:"level,omitempty"` // info | warn | ok | bad
}

// eventBus fans out events to SSE subscribers. One bus serves all three
// streams; subscribers filter by stream on the client side.
type eventBus struct {
	mu   sync.Mutex
	subs map[chan event]struct{}
	hist []event // for late joiners — small ring for replay on connect
}

func newEventBus() *eventBus {
	return &eventBus{subs: make(map[chan event]struct{})}
}

func (b *eventBus) subscribe() chan event {
	ch := make(chan event, 128)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	// Replay history so a late browser tab gets the prior events.
	go func(hist []event) {
		for _, e := range hist {
			select {
			case ch <- e:
			default:
			}
		}
	}(append([]event(nil), b.hist...))
	b.mu.Unlock()
	return ch
}

func (b *eventBus) unsubscribe(ch chan event) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
	close(ch)
}

func (b *eventBus) publish(e event) {
	e.Time = time.Now().Format("15:04:05.000")
	b.mu.Lock()
	b.hist = append(b.hist, e)
	if len(b.hist) > 256 {
		b.hist = b.hist[len(b.hist)-256:]
	}
	for ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
	b.mu.Unlock()
}

// Convenience helpers — one per stream, with a tag for terminal styling.
func (b *eventBus) principal(tag, msg string) {
	b.publish(event{Stream: "principal", Tag: tag, Message: msg, Level: "info"})
}
func (b *eventBus) principalLevel(tag, msg, lvl string) {
	b.publish(event{Stream: "principal", Tag: tag, Message: msg, Level: lvl})
}
func (b *eventBus) target(tag, msg string) {
	b.publish(event{Stream: "target", Tag: tag, Message: msg, Level: "info"})
}
func (b *eventBus) targetWarn(tag, msg string) {
	b.publish(event{Stream: "target", Tag: tag, Message: msg, Level: "warn"})
}
func (b *eventBus) attacker(tag, msg string) {
	b.publish(event{Stream: "attacker", Tag: tag, Message: msg, Level: "info"})
}
func (b *eventBus) attackerOK(tag, msg string) {
	b.publish(event{Stream: "attacker", Tag: tag, Message: msg, Level: "ok"})
}
func (b *eventBus) attackerBad(tag, msg string) {
	b.publish(event{Stream: "attacker", Tag: tag, Message: msg, Level: "bad"})
}

// sseHandler is the HTTP handler that turns subscribe() into an
// EventSource stream.
func (b *eventBus) sseHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch := b.subscribe()
	defer b.unsubscribe(ch)

	// Initial retry hint + comment to open the pipe.
	fmt.Fprint(w, ": connected\nretry: 2000\n\n")
	flusher.Flush()

	ping := time.NewTicker(10 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			buf, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", buf)
			flusher.Flush()
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
