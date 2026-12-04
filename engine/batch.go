package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/xiecang/node-quality/v2/codec"
)

const (
	MihomoVersion  = "1.19.34"
	SingBoxVersion = "1.14.6"
)

type Core string

const (
	Mihomo  Core = "mihomo"
	SingBox Core = "sing-box"
)

// Cores returns all supported proxy measurement engines in canonical order.
func Cores() []Core {
	return []Core{Mihomo, SingBox}
}

// Valid reports whether c is a supported proxy measurement engine.
func (c Core) Valid() bool {
	return c == Mihomo || c == SingBox
}

// Profile identifies a bounded measurement plan profile.
type Profile string

const (
	ProfileGeneral      Profile = "general"
	ProfileAI           Profile = "ai"
	ProfileAvailability Profile = "availability"
	ProfileServices     Profile = "services"
)

// Profiles returns all canonical measurement profiles in evaluation order.
func Profiles() []Profile {
	return []Profile{ProfileGeneral, ProfileAI, ProfileAvailability, ProfileServices}
}

// Valid reports whether p is a supported measurement profile.
func (p Profile) Valid() bool {
	switch p {
	case ProfileGeneral, ProfileAI, ProfileAvailability, ProfileServices:
		return true
	default:
		return false
	}
}

// ParseProfile normalizes and validates a raw profile identifier.
func ParseProfile(raw string) (Profile, bool) {
	p := Profile(strings.ToLower(strings.TrimSpace(raw)))
	return p, p.Valid()
}

type DialContext func(context.Context, string, string) (net.Conn, error)

type BuildInfo struct {
	Profiles      []Profile `json:"profiles"`
	SchemaVersion int       `json:"schema_version"`
	Mihomo        string    `json:"mihomo"`
	SingBox       string    `json:"sing_box"`
	Go            string    `json:"go"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	Tags          []string  `json:"tags"`
}

type RelayInfo struct {
	SupportsTCP bool `json:"supports_tcp" yaml:"supports_tcp"`
	SupportsUDP bool `json:"supports_udp" yaml:"supports_udp"`
	RequiresUDP bool `json:"requires_udp" yaml:"requires_udp"`
}

func Capabilities() BuildInfo {
	result := BuildInfo{
		Profiles:      Profiles(),
		SchemaVersion: codec.SchemaVersion,
		Mihomo:        MihomoVersion,
		SingBox:       SingBoxVersion,
		Go:            runtime.Version(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "-tags" {
				result.Tags = strings.Split(setting.Value, ",")
			}
		}
	}
	return result
}

// Batch owns only a single batch's native outbounds; it never activates TUN or listeners.
type Batch struct {
	dialers       map[string]DialContext
	failures      map[string]error
	mihomoClosers []io.Closer
	box           *box.Box
	endpoints     []adapter.Endpoint
	boxCancel     context.CancelFunc
	closeOnce     sync.Once
	closeErr      error
}

func OpenBatch(ctx context.Context, nodes []codec.Node, core Core) (*Batch, error) {
	if err := codec.ValidateDependencies(nodes); err != nil {
		return nil, err
	}
	b := &Batch{
		dialers:  make(map[string]DialContext, len(nodes)),
		failures: make(map[string]error),
	}
	var err error
	switch core {
	case Mihomo:
		err = b.openMihomo(nodes)
	case SingBox:
		err = b.openSingBox(ctx, nodes)
	default:
		err = fmt.Errorf("unsupported core %q", core)
	}
	if err != nil {
		return nil, errors.Join(sanitizeEngineError(err), b.Close())
	}
	return b, nil
}

func (b *Batch) Dialer(key string) (DialContext, error) {
	d, ok := b.dialers[key]
	if !ok {
		if err := b.failures[key]; err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("missing outbound %s", key)
	}
	return d, nil
}

func (b *Batch) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		b.closeErr = closeSingBox(b.box, b.endpoints)
		if b.boxCancel != nil {
			b.boxCancel()
		}
		for _, c := range slices.Backward(b.mihomoClosers) {
			if err := c.Close(); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, net.ErrClosed) {
				b.closeErr = errors.Join(b.closeErr, err)
			}
		}
	})
	return b.closeErr
}
