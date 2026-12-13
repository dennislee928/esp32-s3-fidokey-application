// pinctl is a command-line companion to the app, used for scripted hardware tests.
//
//	pinctl list
//	pinctl info
//	FIDO_CUR_PIN=... FIDO_NEW_PIN=... pinctl change
//	FIDO_NEW_PIN=... pinctl set-pin
//	pinctl reset --yes-erase-everything   (waits for the key to be plugged in)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/dennislee928/esp32-s3-fidokey/internal/ctaphid"
	"github.com/dennislee928/esp32-s3-fidokey/internal/keyservice"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pinctl list|info|change  (change reads FIDO_CUR_PIN and FIDO_NEW_PIN)")
		os.Exit(2)
	}
	path := os.Getenv("FIDO_KEY_PATH")
	var err error
	switch os.Args[1] {
	case "list":
		var keys []ctaphid.KeyInfo
		if keys, err = ctaphid.Enumerate(); err == nil {
			printJSON(keys)
		}
	case "info":
		var st *keyservice.Status
		if st, err = keyservice.GetStatus(path); err == nil {
			printJSON(st)
		}
	case "change":
		cur, nw := os.Getenv("FIDO_CUR_PIN"), os.Getenv("FIDO_NEW_PIN")
		if cur == "" || nw == "" {
			err = fmt.Errorf("set FIDO_CUR_PIN and FIDO_NEW_PIN")
			break
		}
		if err = keyservice.ChangePIN(path, cur, nw); err == nil {
			fmt.Println("PIN changed")
		}
	case "set-pin":
		if nw := os.Getenv("FIDO_NEW_PIN"); nw == "" {
			err = fmt.Errorf("set FIDO_NEW_PIN")
		} else if err = keyservice.SetPIN(path, nw); err == nil {
			fmt.Println("PIN set")
		}
	case "reset":
		if len(os.Args) < 3 || os.Args[2] != "--yes-erase-everything" {
			err = fmt.Errorf("reset erases ALL credentials and the PIN; pass --yes-erase-everything")
			break
		}
		err = waitAndReset(path)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

// waitAndReset waits for a freshly plugged-in key, then resets it right away,
// since authenticators only accept reset within ~10 s of power-up.
func waitAndReset(path string) error {
	if keys, _ := ctaphid.Enumerate(); len(keys) > 0 {
		fmt.Println("Unplug the key now…")
		for {
			if keys, _ := ctaphid.Enumerate(); len(keys) == 0 {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	fmt.Println("Plug the key in (FIDO USB port)…")
	for {
		if keys, _ := ctaphid.Enumerate(); len(keys) > 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	fmt.Println("Key detected, sending reset. Touch/press the key's button if it asks.")
	if err := keyservice.Reset(path, func() { fmt.Println("Waiting for touch…") }); err != nil {
		return err
	}
	fmt.Println("Key reset: PIN and credentials erased")
	return nil
}
