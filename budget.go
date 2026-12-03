package nodequality

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Budget enforces a shared bandwidth rate and active download concurrency across evaluations.
type Budget struct {
	limiter        *rate.Limiter
	slotMu         sync.Mutex
	slotActive     int
	slotLimit      int
	slotWaiters    []chan struct{}
	waitGate       chan struct{}
	mu             sync.Mutex
	credit         int
	bytesPerSecond int64
	downloaded     atomic.Int64
	queueWait      atomic.Int64
}

type BudgetStats struct {
	DownloadedBytes int64
	QueueWait       time.Duration
	ActiveNodes     int
	NodeConcurrency int
	BytesPerSecond  int64
}

func (b *Budget) Stats() BudgetStats {
	b.slotMu.Lock()
	active, limit := b.slotActive, b.slotLimit
	b.slotMu.Unlock()
	return BudgetStats{
		DownloadedBytes: b.downloaded.Load(),
		QueueWait:       time.Duration(b.queueWait.Load()),
		ActiveNodes:     active,
		// Keep NodeConcurrency >= ActiveNodes while excess in-flight downloads drain
		// after a dynamic SetNodeConcurrency reduction.
		NodeConcurrency: max(limit, active),
		BytesPerSecond:  b.bytesPerSecond,
	}
}

// TargetNodeConcurrency returns the currently configured download concurrency target.
func (b *Budget) TargetNodeConcurrency() int {
	b.slotMu.Lock()
	defer b.slotMu.Unlock()
	return b.slotLimit
}

// SetNodeConcurrency dynamically updates the download concurrency target (clamped to 1..128)
// and wakes any queued downloads that now fit within the new limit.
func (b *Budget) SetNodeConcurrency(nodes int) int {
	clamped := min(128, max(1, nodes))
	b.slotMu.Lock()
	b.slotLimit = clamped
	b.grantSlotWaitersLocked()
	b.slotMu.Unlock()
	return clamped
}

// NewBudget creates a shared download budget. An optional positive nodeConcurrency (1..128)
// bounds simultaneous node downloads (defaults to 1).
func NewBudget(bytesPerSecond int64, nodeConcurrency ...int) *Budget {
	nodes := 1
	if len(nodeConcurrency) > 0 && nodeConcurrency[0] > 0 {
		nodes = min(128, nodeConcurrency[0])
	}
	return newBudget(max(0, bytesPerSecond), nodes)
}

func NewBudgetWithConcurrency(bytesPerSecond int64, nodes int) (*Budget, error) {
	if bytesPerSecond < 0 || nodes < 1 || nodes > 128 {
		return nil, errors.New("invalid shared bandwidth budget")
	}
	return newBudget(bytesPerSecond, nodes), nil
}

func newBudget(bytesPerSecond int64, nodes int) *Budget {
	b := &Budget{
		slotLimit:      nodes,
		waitGate:       make(chan struct{}, 1),
		bytesPerSecond: bytesPerSecond,
	}
	if bytesPerSecond > 0 {
		burst := min(int64(2<<20), max(int64(32<<10), bytesPerSecond/20))
		b.limiter = rate.NewLimiter(rate.Limit(bytesPerSecond), int(burst))
	}
	return b
}

func (b *Budget) acquireSlot(ctx context.Context) (int, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	b.slotMu.Lock()
	if b.slotActive < b.slotLimit && len(b.slotWaiters) == 0 {
		b.slotActive++
		limit := b.slotLimit
		b.slotMu.Unlock()
		return limit, false, nil
	}
	wait := make(chan struct{})
	b.slotWaiters = append(b.slotWaiters, wait)
	b.slotMu.Unlock()

	select {
	case <-wait:
		b.slotMu.Lock()
		limit := max(b.slotLimit, b.slotActive)
		b.slotMu.Unlock()
		return limit, true, nil
	case <-ctx.Done():
		b.slotMu.Lock()
		removed := false
		for i, ch := range b.slotWaiters {
			if ch == wait {
				copy(b.slotWaiters[i:], b.slotWaiters[i+1:])
				b.slotWaiters[len(b.slotWaiters)-1] = nil
				b.slotWaiters = b.slotWaiters[:len(b.slotWaiters)-1]
				if len(b.slotWaiters) == 0 {
					b.slotWaiters = nil
				}
				removed = true
				break
			}
		}
		if !removed {
			// Raced with a direct slot handoff; release the granted slot immediately.
			b.releaseSlotLocked()
		}
		b.slotMu.Unlock()
		return 0, true, ctx.Err()
	}
}

func (b *Budget) releaseSlot() {
	b.slotMu.Lock()
	b.releaseSlotLocked()
	b.slotMu.Unlock()
}

func (b *Budget) releaseSlotLocked() {
	if b.slotActive > 0 {
		b.slotActive--
	}
	b.grantSlotWaitersLocked()
}

func (b *Budget) grantSlotWaitersLocked() {
	for b.slotActive < b.slotLimit && len(b.slotWaiters) > 0 {
		ch := b.slotWaiters[0]
		b.slotWaiters[0] = nil
		b.slotWaiters = b.slotWaiters[1:]
		b.slotActive++
		close(ch)
	}
	if len(b.slotWaiters) == 0 {
		b.slotWaiters = nil
	}
}

var downloadBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 64<<10)
		return &buf
	},
}

func (b *Budget) take(ctx context.Context, n int) (time.Duration, error) {
	if b.limiter == nil {
		return 0, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	b.mu.Lock()
	now := time.Now()
	b.capCredit(now)
	prepaid := min(n, b.credit)
	if b.limiter.AllowN(now, n-prepaid) {
		b.credit -= prepaid
		b.mu.Unlock()
		return 0, nil
	}
	b.mu.Unlock()

	waitStart := time.Now()
	select {
	case b.waitGate <- struct{}{}:
	case <-ctx.Done():
		return time.Since(waitStart), ctx.Err()
	}
	defer func() { <-b.waitGate }()

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return time.Since(waitStart), err
		}
		b.mu.Lock()
		now = time.Now()
		b.capCredit(now)
		prepaid = min(n, b.credit)
		if b.limiter.AllowN(now, n-prepaid) {
			b.credit -= prepaid
			b.mu.Unlock()
			return time.Since(waitStart), nil
		}
		delay := time.Duration(float64(n-prepaid-int(b.limiter.TokensAt(now))) / float64(b.limiter.Limit()) * float64(time.Second))
		b.mu.Unlock()
		waitDur := max(time.Microsecond, delay)
		if timer == nil {
			timer = time.NewTimer(waitDur)
		} else {
			timer.Reset(waitDur)
		}
		select {
		case <-timer.C:
		case <-ctx.Done():
			return time.Since(waitStart), ctx.Err()
		}
	}
}

func (b *Budget) capCredit(now time.Time) {
	b.credit = min(b.credit, max(0, b.limiter.Burst()-int(max(0, b.limiter.TokensAt(now)))))
}

func (b *Budget) refund(n int) {
	if b.limiter == nil || n == 0 {
		return
	}
	b.mu.Lock()
	b.credit += n
	b.capCredit(time.Now())
	b.mu.Unlock()
}

type probeHTTPError struct{ status int }

func (e *probeHTTPError) Error() string { return fmt.Sprintf("probe HTTP status %d", e.status) }

type externalDownloadHTTPError struct{ status int }

func (e *externalDownloadHTTPError) Error() string {
	return fmt.Sprintf("download HTTP status %d", e.status)
}

func (e *externalDownloadHTTPError) isProbeOrigin() bool {
	// 403/429 on an external static host/CDN usually reflects exit-IP rate-limiting
	// or blocking rather than download-source downtime; treat as non-infrastructure
	// so callers apply per-node backoff instead of tight-looping retries.
	return e.status != http.StatusForbidden && e.status != http.StatusTooManyRequests
}

func isRejectedDownloadContentType(raw string) bool {
	mediaType := strings.TrimSpace(raw)
	if mediaType == "" {
		return false
	}
	if before, _, ok := strings.Cut(mediaType, ";"); ok {
		mediaType = strings.TrimSpace(before)
	}
	switch strings.ToLower(mediaType) {
	case "text/html", "application/xhtml+xml", "text/plain", "application/json", "text/xml", "application/xml":
		return true
	default:
		return false
	}
}

func (b *Budget) copyStream(ctx context.Context, source io.Reader, quota int64) (int64, time.Duration, error) {
	bufPtr := downloadBufPool.Get().(*[]byte)
	buffer := *bufPtr
	defer downloadBufPool.Put(bufPtr)

	var total int64
	var pendingDownloaded int64
	var wait time.Duration
	localCredit := 0

	defer func() {
		if pendingDownloaded > 0 {
			b.downloaded.Add(pendingDownloaded)
		}
		if localCredit > 0 {
			b.refund(localCredit)
		}
	}()

	var maxBorrow int64
	if b.limiter != nil {
		maxBorrow = min(int64(256<<10), min(int64(b.limiter.Burst()), max(int64(1), b.bytesPerSecond/4)))
	}

	for total < quota {
		if err := ctx.Err(); err != nil {
			return total, wait, err
		}
		remaining := quota - total
		chunk := min(int64(len(buffer)), remaining)
		if b.limiter != nil {
			if localCredit == 0 {
				borrow := min(remaining, maxBorrow)
				elapsed, chargeErr := b.take(ctx, int(borrow))
				wait += elapsed
				if chargeErr != nil {
					return total, wait, chargeErr
				}
				localCredit = int(borrow)
			}
			chunk = min(chunk, int64(localCredit))
		}
		if err := ctx.Err(); err != nil {
			return total, wait, err
		}
		n, readErr := source.Read(buffer[:chunk])
		if n > 0 {
			total += int64(n)
			pendingDownloaded += int64(n)
			if pendingDownloaded >= 256<<10 {
				b.downloaded.Add(pendingDownloaded)
				pendingDownloaded = 0
			}
			if b.limiter != nil {
				localCredit -= n
			}
		}
		if readErr != nil {
			if ctx.Err() != nil && (errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF)) {
				return total, wait, ctx.Err()
			}
			if errors.Is(readErr, io.EOF) && total == quota {
				return total, wait, nil
			}
			if errors.Is(readErr, io.EOF) {
				readErr = io.ErrUnexpectedEOF
			}
			return total, wait, readErr
		}
		if n == 0 {
			return total, wait, io.ErrNoProgress
		}
	}
	return total, wait, nil
}

func measureDownload(ctx context.Context, client *http.Client, plan Plan, budget *Budget) (Metrics, error) {
	if budget == nil {
		return Metrics{}, errors.New("missing shared worker bandwidth budget")
	}
	queuedAt := time.Now()
	slotLimit, waited, err := budget.acquireSlot(ctx)
	if err != nil {
		if waited {
			budget.queueWait.Add(int64(time.Since(queuedAt)))
		}
		return Metrics{}, err
	}
	defer budget.releaseSlot()
	started := time.Now()
	var queueWait time.Duration
	if waited {
		queueWait = started.Sub(queuedAt)
		budget.queueWait.Add(int64(queueWait))
	}
	sampleCtx, cancel := context.WithTimeout(ctx, plan.SampleWindow)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	metrics := Metrics{BandwidthQueueWait: queueWait, DownloadNodeConcurrency: slotLimit}
	var criticalFailures []error
	var transientFailures []error
	var headers []time.Duration
	var streamOK int
	isCriticalErr := func(err error) bool {
		if err == nil {
			return false
		}
		if _, ok := errors.AsType[*probeHTTPError](err); ok {
			return true
		}
		if _, ok := errors.AsType[*externalDownloadHTTPError](err); ok {
			return true
		}
		if errors.Is(err, errNodeAuthRequired) ||
			errors.Is(err, errInvalidProbeSignature) ||
			errors.Is(err, errInvalidDownloadEncoding) ||
			errors.Is(err, errInvalidDownloadContent) ||
			errors.Is(err, errDownloadRedirect) {
			return true
		}
		if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
			return true
		}
		origin, _ := failureOrigin(err, ctx)
		return origin != FailureOriginUnknown
	}
	isWindowEnd := func(err error) bool {
		return ctx.Err() == nil && sampleCtx.Err() == context.DeadlineExceeded && errors.Is(err, context.DeadlineExceeded)
	}
	maxStreamAttempts := 1
	if plan.DownloadConcurrency >= 2 {
		maxStreamAttempts = 2
	}
	externalURL := strings.TrimSpace(plan.DownloadURL)
	useExternal := externalURL != ""
	hasBytesTemplate := useExternal && strings.Contains(externalURL, "{bytes}")
	var nextOffset int64
	for i := range plan.DownloadConcurrency {
		quota := plan.DownloadBytes / int64(plan.DownloadConcurrency)
		if int64(i) < plan.DownloadBytes%int64(plan.DownloadConcurrency) {
			quota++
		}
		if quota == 0 {
			continue
		}
		streamOffset := nextOffset
		nextOffset += quota
		wg.Go(func() {
			var streamBytes int64
			var streamWait time.Duration
			var streamErr error
			for attempt := 0; attempt < maxStreamAttempts && streamBytes < quota; attempt++ {
				if attempt > 0 && (ctx.Err() != nil || sampleCtx.Err() != nil) {
					break
				}
				remaining := quota - streamBytes
				var targetURL string
				if useExternal {
					if hasBytesTemplate {
						targetURL = strings.ReplaceAll(externalURL, "{bytes}", strconv.FormatInt(remaining, 10))
					} else {
						targetURL = externalURL
					}
				} else {
					targetURL = probeEndpoint(plan.ProbeURL, "download") + "?bytes=" + strconv.FormatInt(remaining, 10)
				}
				request, reqErr := http.NewRequestWithContext(sampleCtx, http.MethodGet, targetURL, nil)
				if reqErr != nil {
					streamErr = reqErr
					break
				}
				if useExternal {
					request.Header.Set("Accept-Encoding", "identity")
					if !hasBytesTemplate {
						start := streamOffset + streamBytes
						end := streamOffset + quota - 1
						request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
					}
				} else {
					setProbeHeaders(request, plan)
				}
				wasReused := false
				request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { wasReused = info.Reused }}))
				headerStarted := time.Now()
				response, doErr := client.Do(request)
				ttfb := time.Since(headerStarted)
				var count int64
				var wait time.Duration
				responseValid := false
				err := doErr
				if err == nil {
					if useExternal {
						ce := strings.TrimSpace(response.Header.Get("Content-Encoding"))
						switch {
						case response.StatusCode == http.StatusProxyAuthRequired:
							err = errNodeAuthRequired
						case response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent:
							err = &externalDownloadHTTPError{status: response.StatusCode}
						case ce != "" && !strings.EqualFold(ce, "identity"):
							err = errInvalidDownloadEncoding
						case isRejectedDownloadContentType(response.Header.Get("Content-Type")):
							err = errInvalidDownloadContent
						default:
							responseValid = true
							count, wait, err = budget.copyStream(sampleCtx, response.Body, remaining)
						}
					} else {
						probeSig := response.Header.Get("X-Node-Quality-Probe") == "2"
						if response.StatusCode == http.StatusProxyAuthRequired && !probeSig {
							err = errNodeAuthRequired
						} else if response.StatusCode != http.StatusOK {
							err = &probeHTTPError{status: response.StatusCode}
						} else if !probeSig {
							err = errInvalidProbeSignature
						} else {
							responseValid = true
							count, wait, err = budget.copyStream(sampleCtx, response.Body, remaining)
						}
					}
					response.Body.Close()
				}
				streamBytes += count
				streamWait += wait
				if responseValid {
					mu.Lock()
					headers = append(headers, ttfb)
					if wasReused {
						metrics.DownloadReusedHeaderSamples++
					}
					mu.Unlock()
				}
				streamErr = err
				if err == nil || isWindowEnd(err) || isCriticalErr(err) {
					break
				}
			}
			mu.Lock()
			metrics.DownloadBytes += streamBytes
			metrics.AggregateLimiterWait += streamWait
			if streamErr == nil || isWindowEnd(streamErr) {
				streamOK++
			} else if isCriticalErr(streamErr) {
				criticalFailures = append(criticalFailures, streamErr)
			} else {
				transientFailures = append(transientFailures, streamErr)
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	if len(criticalFailures) == 0 && len(transientFailures) > 0 && ctx.Err() == nil && plan.DownloadConcurrency >= 2 && streamOK >= (plan.DownloadConcurrency+1)/2 {
		if metrics.DownloadBytes >= plan.DownloadBytes/2 || (sampleCtx.Err() == context.DeadlineExceeded && metrics.DownloadBytes > 0) {
			transientFailures = nil
		}
	}
	failures := append(criticalFailures, transientFailures...)
	metrics.DownloadDuration = time.Since(started)
	metrics.DownloadEndReason = DownloadEndError
	if len(failures) == 0 && ctx.Err() == nil {
		if metrics.DownloadBytes >= plan.DownloadBytes {
			metrics.DownloadEndReason = DownloadEndBudget
		} else if sampleCtx.Err() == context.DeadlineExceeded {
			metrics.DownloadEndReason = DownloadEndWindow
		} else if plan.DownloadConcurrency >= 2 && metrics.DownloadBytes >= plan.DownloadBytes/2 {
			metrics.DownloadEndReason = DownloadEndPartialBudget
		}
	}
	metrics.DownloadHeadersMedian = median(headers)
	metrics.DownloadHeaderSamples = len(headers)
	metrics.RateLimitBytesPerSecond = max(0, budget.bytesPerSecond)
	metrics.RateLimited = metrics.AggregateLimiterWait > 0
	if metrics.DownloadDuration > 0 {
		metrics.GoodputBytesPerSecond = float64(metrics.DownloadBytes) / metrics.DownloadDuration.Seconds()
	}
	if ctx.Err() != nil {
		return metrics, ctx.Err()
	}
	if len(failures) > 0 {
		return metrics, errors.Join(failures...)
	}
	if metrics.DownloadBytes == 0 {
		return metrics, errors.New("empty download sample")
	}
	return metrics, nil
}
