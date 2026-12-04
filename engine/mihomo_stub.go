//go:build xcproxy_server

package engine

import (
	"errors"

	"github.com/xiecang/node-quality/v2/codec"
)

func (b *Batch) openMihomo([]codec.Node) error {
	return errors.New("mihomo runtime disabled in xcproxy_server build")
}
