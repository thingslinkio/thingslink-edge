package app

import (
	"fmt"
	"runtime"
)

// Build metadata injected via -ldflags at compile time.
var (
	Version   = "0.4.0"
	Commit    = "unknown"
	BuildTime = "unknown"
)

// Info describes the running ThingsLink Edge binary build and host platform.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"buildTime"`
	GoVersion string `json:"goVersion"`
	OSArch    string `json:"osArch"`
}

// BuildInfo returns structured version metadata for CLI output and edge heartbeats.
func BuildInfo() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildTime: BuildTime,
		GoVersion: runtime.Version(),
		OSArch:    fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
	}
}
