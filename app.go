package main

import (
	"context"
	"sync"

	"github.com/dennislee928/esp32-s3-fidokey/internal/ctaphid"
	"github.com/dennislee928/esp32-s3-fidokey/internal/keyservice"
)

// App is bound to the frontend. Device access is serialised; PINs are never logged.
type App struct {
	ctx context.Context
	mu  sync.Mutex
}

func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// ListKeys returns the connected ESP32-S3 FIDO2 keys.
func (a *App) ListKeys() ([]ctaphid.KeyInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys, err := ctaphid.Enumerate()
	if keys == nil {
		keys = []ctaphid.KeyInfo{}
	}
	return keys, err
}

// KeyStatus reads the PIN state of the key at path (empty = first key).
func (a *App) KeyStatus(path string) (*keyservice.Status, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return keyservice.GetStatus(path)
}

// ChangePIN changes the PIN after the key verifies the current PIN.
func (a *App) ChangePIN(path, current, newPIN string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return keyservice.ChangePIN(path, current, newPIN)
}

// SetPIN sets the first PIN on a key that has none.
func (a *App) SetPIN(path, newPIN string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return keyservice.SetPIN(path, newPIN)
}
