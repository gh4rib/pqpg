//go:build nooqs || !linux || !(amd64 || arm64)

package main

import "fmt"

func handleOQSDiagnostics() { fmt.Println("[-] " + oqsUnavailable()) }
