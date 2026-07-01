package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// eventMsg is the JSON payload pushed to the browser for each kernel event.
type eventMsg struct {
	Subsystem string `json:"subsystem"`
	Type      string `json:"type"`
	Source    string `json:"source"`
	PID       uint32 `json:"pid,omitempty"`
	Comm      string `json:"comm,omitempty"`
}

// handleEventStream is a Server-Sent Events endpoint. It subscribes to every
// enabled subsystem's ring buffer and forwards each event to the browser as
// it arrives. The streamer fans out to multiple subscribers, so this taps the
// same event flow the remediator consumes without disturbing it.
//
// The subscription lifetime is bound to the request context: when the browser
// disconnects, http closes the context, the streamer drops the subscription,
// and the fan-in goroutines exit.
func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ctx := r.Context()

	// Fan-in: each subsystem subscription feeds one shared channel.
	merged := make(chan ebpf.Event, 256)
	var wg sync.WaitGroup
	for _, sub := range s.deps.Subsystems {
		ch, err := s.deps.Streamer.Subscribe(ctx, sub)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func(in <-chan ebpf.Event) {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case evt, open := <-in:
					if !open {
						return
					}
					select {
					case merged <- evt:
					case <-ctx.Done():
						return
					}
				}
			}
		}(ch)
	}

	// Close merged once all subscription readers have exited.
	go func() { wg.Wait(); close(merged) }()

	// Initial comment so the browser's EventSource opens promptly.
	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	for {
		select {
		case <-ctx.Done():
			return
		case evt, open := <-merged:
			if !open {
				return
			}
			payload, err := json.Marshal(toEventMsg(evt))
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: kernel\ndata: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func toEventMsg(evt ebpf.Event) eventMsg {
	return eventMsg{
		Subsystem: string(evt.Subsystem),
		Type:      evt.Type.String(),
		Source:    eventSourceString(evt),
		PID:       evt.PID,
		Comm:      evt.Comm,
	}
}

// eventSourceString derives a display identifier for an event. For network
// events it decodes the source IP from the payload (XDP/TC have no process
// context); otherwise it falls back to PID/comm. Mirrors the remediator's
// eventSource without exporting it.
func eventSourceString(evt ebpf.Event) string {
	if evt.Subsystem == rules.SubsystemNetwork && len(evt.RawData) >= 36 {
		v4 := evt.RawData[32:36]
		if v4[0]|v4[1]|v4[2]|v4[3] != 0 {
			return netip.AddrFrom4([4]byte{v4[0], v4[1], v4[2], v4[3]}).String()
		}
	}
	if evt.PID != 0 {
		return fmt.Sprintf("pid %d", evt.PID)
	}
	if evt.Comm != "" {
		return evt.Comm
	}
	return "—"
}
