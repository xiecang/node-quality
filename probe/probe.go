package probe

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/time/rate"
)

var downloadPayload [128 << 10]byte

func init() {
	var seed [32]byte
	copy(seed[:], "node-quality-v2-download-payload")
	rng := rand.NewChaCha8(seed)
	_, _ = rng.Read(downloadPayload[:])
}

type streamFrame struct {
	Kind             string `json:"kind"`
	Sequence         int64  `json:"sequence"`
	IdleMilliseconds int64  `json:"idle_ms,omitempty"`
}

// Policy holds reloadable probe authentication and download egress guardrails.
type Policy struct {
	Token             string
	MaxBytesPerSecond int64 // 0 = unlimited
	DailyBytesLimit   int64 // 0 = unlimited (rolling UTC day)
}

type Options struct {
	Token             string
	PolicyFunc        func() Policy
	MaxSessions       int
	MaxDownloadBytes  int64
	MaxBytesPerSecond int64
	DailyBytesLimit   int64
	MaxDuration       time.Duration
	FrameInterval     time.Duration
	Now               func() time.Time
}

var errDailyBudgetExhausted = errors.New("probe daily egress budget exhausted")

type downloadGuard struct {
	mu        sync.Mutex
	day       int64
	dailySent int64
	rateBPS   int64
	burst     int64
	limiter   *rate.Limiter
}

func utcDayNumber(t time.Time) int64 {
	return t.UTC().Unix() / 86400
}

func probeBurst(maxBPS int64) int64 {
	if maxBPS <= 0 {
		return 0
	}
	if maxBPS < int64(len(downloadPayload)) {
		return max(int64(1), maxBPS)
	}
	return min(int64(2<<20), max(int64(len(downloadPayload)), maxBPS/4))
}

func (g *downloadGuard) resetDayLocked(day int64) {
	if g.day != day {
		g.day = day
		g.dailySent = 0
	}
}

func (g *downloadGuard) canStart(now time.Time, dailyLimit int64) bool {
	if dailyLimit <= 0 {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.resetDayLocked(utcDayNumber(now))
	return g.dailySent < dailyLimit
}

func (g *downloadGuard) limiterForLocked(maxBPS int64) (*rate.Limiter, int64) {
	if maxBPS <= 0 {
		g.rateBPS, g.burst, g.limiter = 0, 0, nil
		return nil, 0
	}
	if g.limiter == nil || g.rateBPS != maxBPS {
		burst := probeBurst(maxBPS)
		g.rateBPS = maxBPS
		g.burst = burst
		g.limiter = rate.NewLimiter(rate.Limit(maxBPS), int(burst))
	}
	return g.limiter, g.burst
}

func (g *downloadGuard) reserve(ctx context.Context, now time.Time, want, maxBPS, dailyLimit int64) (int64, int64, error) {
	day := utcDayNumber(now)
	g.mu.Lock()
	limiter, burst := g.limiterForLocked(maxBPS)
	chunk := want
	if burst > 0 && chunk > burst {
		chunk = burst
	}
	if dailyLimit > 0 {
		g.resetDayLocked(day)
		remaining := dailyLimit - g.dailySent
		if remaining <= 0 {
			g.mu.Unlock()
			return 0, day, errDailyBudgetExhausted
		}
		if chunk > remaining {
			chunk = remaining
		}
		g.dailySent += chunk
	}
	g.mu.Unlock()

	if limiter != nil {
		if err := limiter.WaitN(ctx, int(chunk)); err != nil {
			if dailyLimit > 0 {
				g.refund(day, chunk)
			}
			return 0, day, err
		}
	}
	return chunk, day, nil
}

func (g *downloadGuard) refund(day, unused int64) {
	if unused <= 0 {
		return
	}
	g.mu.Lock()
	if g.day == day {
		g.dailySent = max(int64(0), g.dailySent-unused)
	}
	g.mu.Unlock()
}

func (g *downloadGuard) recordDaily(now time.Time, sent int64) {
	if sent <= 0 {
		return
	}
	g.mu.Lock()
	g.resetDayLocked(utcDayNumber(now))
	g.dailySent += sent
	g.mu.Unlock()
}

// Stats is a point-in-time snapshot of probe download egress and session saturation.
type Stats struct {
	DownloadBytesTotal      int64
	DownloadDailyBytes      int64
	DownloadDailyLimitBytes int64
	DownloadRateLimitBPS    int64
	ActiveSessions          int
	MaxSessions             int
	RejectionsDailyLimit    uint64
	RejectionsMaxSessions   uint64
}

// Server serves /api/v2/probe/{health,download,sse,ws} and exposes live egress/session stats.
type Server struct {
	handler               http.Handler
	guard                 *downloadGuard
	policyFn              func() Policy
	nowFn                 func() time.Time
	maxSessions           int
	activeSessions        atomic.Int64
	downloadBytesTotal    atomic.Int64
	rejectionsDailyLimit  atomic.Uint64
	rejectionsMaxSessions atomic.Uint64
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// Stats returns current download egress counters, limits, and session saturation.
func (s *Server) Stats() Stats {
	pol := s.policyFn()
	now := s.nowFn()
	return Stats{
		DownloadBytesTotal:      s.downloadBytesTotal.Load(),
		DownloadDailyBytes:      s.guard.dailyBytes(now),
		DownloadDailyLimitBytes: max(int64(0), pol.DailyBytesLimit),
		DownloadRateLimitBPS:    max(int64(0), pol.MaxBytesPerSecond),
		ActiveSessions:          int(s.activeSessions.Load()),
		MaxSessions:             s.maxSessions,
		RejectionsDailyLimit:    s.rejectionsDailyLimit.Load(),
		RejectionsMaxSessions:   s.rejectionsMaxSessions.Load(),
	}
}

func (g *downloadGuard) dailyBytes(now time.Time) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.resetDayLocked(utcDayNumber(now))
	return g.dailySent
}

// Handler serves /api/v2/probe/{health,download,sse,ws} without buffering payloads in memory.
func Handler(options Options) http.Handler {
	return NewServer(options)
}

// NewServer creates a reusable probe server exposing both http.Handler and Stats.
func NewServer(options Options) *Server {
	if options.MaxSessions <= 0 {
		options.MaxSessions = 128
	}
	if options.MaxDownloadBytes <= 0 {
		options.MaxDownloadBytes = 256 << 20
	}
	if options.MaxDuration <= 0 {
		options.MaxDuration = 10 * time.Minute
	}
	if options.FrameInterval <= 0 {
		options.FrameInterval = time.Second
	}
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	policyFn := options.PolicyFunc
	if policyFn == nil {
		staticPolicy := Policy{
			Token:             options.Token,
			MaxBytesPerSecond: options.MaxBytesPerSecond,
			DailyBytesLimit:   options.DailyBytesLimit,
		}
		policyFn = func() Policy { return staticPolicy }
	}
	guard := &downloadGuard{}
	srv := &Server{
		guard:       guard,
		policyFn:    policyFn,
		nowFn:       nowFn,
		maxSessions: options.MaxSessions,
	}
	sessions := make(chan struct{}, options.MaxSessions)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v2/probe/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/v2/probe/download", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if err != nil || n <= 0 || n > options.MaxDownloadBytes {
			http.Error(w, "invalid download byte budget", http.StatusBadRequest)
			return
		}
		pol := policyFn()
		if !guard.canStart(nowFn(), pol.DailyBytesLimit) {
			srv.rejectionsDailyLimit.Add(1)
			w.Header().Set("Retry-After", "60")
			http.Error(w, errDailyBudgetExhausted.Error(), http.StatusServiceUnavailable)
			return
		}
		controller := http.NewResponseController(w)
		if e := controller.SetWriteDeadline(time.Time{}); e != nil && !errors.Is(e, http.ErrNotSupported) {
			http.Error(w, "cannot clear download deadline", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		w.Header().Set("Cache-Control", "no-store")
		for n > 0 {
			if r.Context().Err() != nil {
				return
			}
			pol = policyFn()
			dailyLimit := pol.DailyBytesLimit
			chunk := min(int64(len(downloadPayload)), n)
			allowed, day, resErr := guard.reserve(r.Context(), nowFn(), chunk, pol.MaxBytesPerSecond, dailyLimit)
			if resErr != nil || allowed <= 0 {
				if errors.Is(resErr, errDailyBudgetExhausted) {
					srv.rejectionsDailyLimit.Add(1)
				}
				return
			}
			written, e := w.Write(downloadPayload[:allowed])
			if written > 0 {
				srv.downloadBytesTotal.Add(int64(written))
				if dailyLimit <= 0 {
					guard.recordDaily(nowFn(), int64(written))
				}
			}
			if dailyLimit > 0 && int64(written) < allowed {
				guard.refund(day, allowed-int64(written))
			}
			if e != nil || written == 0 {
				return
			}
			n -= int64(written)
		}
	})
	stream := func(w http.ResponseWriter, r *http.Request, useWS bool) {
		ms, err := strconv.ParseInt(r.URL.Query().Get("duration_ms"), 10, 64)
		if err != nil || ms <= 0 || ms > options.MaxDuration.Milliseconds() {
			http.Error(w, "invalid stream duration", http.StatusBadRequest)
			return
		}
		duration := time.Duration(ms) * time.Millisecond
		ctx, cancel := context.WithTimeout(r.Context(), duration+15*time.Second)
		defer cancel()
		var send func(streamFrame) error
		if useWS {
			connection, e := websocket.Accept(w, r, nil)
			if e != nil {
				return
			}
			defer connection.CloseNow()
			ctx = connection.CloseRead(ctx)
			send = func(frame streamFrame) error {
				content, e := json.Marshal(frame)
				if e != nil {
					return e
				}
				return connection.Write(ctx, websocket.MessageText, content)
			}
		} else {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-store, no-transform")
			w.Header().Set("X-Accel-Buffering", "no")
			controller := http.NewResponseController(w)
			if e := controller.SetWriteDeadline(time.Time{}); e != nil && !errors.Is(e, http.ErrNotSupported) {
				http.Error(w, "cannot clear stream deadline", http.StatusInternalServerError)
				return
			}
			send = func(frame streamFrame) error {
				content, e := json.Marshal(frame)
				if e != nil {
					return e
				}
				if _, e = fmt.Fprintf(w, "data: %s\n\n", content); e != nil {
					return e
				}
				return controller.Flush()
			}
		}
		_ = emitStream(ctx, duration, options.FrameInterval, send)
	}
	mux.HandleFunc("GET /api/v2/probe/sse", func(w http.ResponseWriter, r *http.Request) { stream(w, r, false) })
	mux.HandleFunc("GET /api/v2/probe/ws", func(w http.ResponseWriter, r *http.Request) { stream(w, r, true) })
	srv.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Node-Quality-Probe", "2")
		if expected := policyFn().Token; expected != "" {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		if r.URL.Path == "/api/v2/probe/health" {
			mux.ServeHTTP(w, r)
			return
		}
		select {
		case sessions <- struct{}{}:
			srv.activeSessions.Add(1)
			defer func() {
				srv.activeSessions.Add(-1)
				<-sessions
			}()
		case <-r.Context().Done():
			return
		default:
			srv.rejectionsMaxSessions.Add(1)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "probe capacity exhausted", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	})
	return srv
}

const maxSilentIdleWindow = 25 * time.Second

func streamIdleBounds(started time.Time, duration time.Duration) (time.Time, time.Time) {
	idleDuration := min(duration/3, maxSilentIdleWindow)
	idleStart := started.Add((duration - idleDuration) / 2)
	return idleStart, idleStart.Add(idleDuration)
}

func emitStream(ctx context.Context, duration, interval time.Duration, send func(streamFrame) error) error {
	if duration < 3*interval {
		interval = max(10*time.Millisecond, duration/6)
	}
	started := time.Now()
	idleStart, idleEnd := streamIdleBounds(started, duration)
	end := started.Add(duration)
	var sequence int64
	idleSent := false
	resumedSent := false
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		now := time.Now()
		if !now.Before(end) {
			if !idleSent {
				if err := send(streamFrame{Kind: "idle", Sequence: sequence, IdleMilliseconds: 1}); err != nil {
					return err
				}
				idleSent = true
			}
			if !resumedSent {
				sequence++
				if err := send(streamFrame{Kind: "data", Sequence: sequence}); err != nil {
					return err
				}
				resumedSent = true
			}
			return send(streamFrame{Kind: "done", Sequence: sequence})
		}
		if !now.Before(idleStart) && now.Before(idleEnd) {
			if !idleSent {
				idleMS := max(int64(1), idleEnd.Sub(now).Milliseconds())
				if err := send(streamFrame{Kind: "idle", Sequence: sequence, IdleMilliseconds: idleMS}); err != nil {
					return err
				}
				idleSent = true
			}
		} else {
			sequence++
			if err := send(streamFrame{Kind: "data", Sequence: sequence}); err != nil {
				return err
			}
			if idleSent {
				resumedSent = true
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
