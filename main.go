package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()
	err := wails.Run(&options.App{
		Title:            "ESP32-S3 Key PIN Manager",
		Width:            460,
		Height:           640,
		MinWidth:         400,
		MinHeight:        560,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 246, G: 247, B: 249, A: 255},
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
		Mac:              &mac.Options{About: &mac.AboutInfo{Title: "ESP32-S3 Key PIN Manager", Message: "Change the PIN of an ESP32-S3 FIDO2 security key."}},
	})
	if err != nil {
		log.Fatal(err)
	}
}
