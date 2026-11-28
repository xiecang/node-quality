package engine

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestCoreVersionsMatchBuildInfo(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("build info unavailable")
	}
	var gotMihomo, gotSingBox string
	for _, dep := range info.Deps {
		switch dep.Path {
		case "github.com/metacubex/mihomo":
			gotMihomo = strings.TrimPrefix(dep.Version, "v")
		case "github.com/sagernet/sing-box":
			gotSingBox = strings.TrimPrefix(dep.Version, "v")
		}
	}
	if gotMihomo != "" && gotMihomo != MihomoVersion {
		t.Fatalf("MihomoVersion=%q does not match go.mod dependency %q", MihomoVersion, gotMihomo)
	}
	if gotSingBox != "" && gotSingBox != SingBoxVersion {
		t.Fatalf("SingBoxVersion=%q does not match go.mod dependency %q", SingBoxVersion, gotSingBox)
	}
}
