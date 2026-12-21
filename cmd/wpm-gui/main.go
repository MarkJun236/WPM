//go:build windows

// Command wpm-gui is the desktop app: a window over the same scan and
// whitelist operations the wpm command line offers.
package main

import (
	"embed"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend
var assets embed.FS

// build is stamped by the build script.
var build = "dev"

func main() {
	app := &App{}
	err := wails.Run(&options.App{
		Title:         "WPM 端口管理",
		Width:         1240,
		Height:        780,
		MinWidth:      960,
		MinHeight:     560,
		AssetServer:   &assetserver.Options{Assets: assets},
		OnBeforeClose: app.beforeClose,
		Bind:          []interface{}{app},
	})
	if err != nil {
		os.Exit(1)
	}
}
