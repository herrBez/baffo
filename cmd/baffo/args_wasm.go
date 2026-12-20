//go:build js && wasm

package main

import (
	"os"
	"syscall/js"
)

// configureArgs appends the browser-provided document after the short command
// line. The JavaScript value is copied into Go memory without using argv, whose
// bootstrap storage is limited by the Go WASM runtime.
func configureArgs() {
	input := js.Global().Get("baffoWASMInput")
	if input.Type() == js.TypeString {
		os.Args = append(os.Args, input.String())
	}
}
