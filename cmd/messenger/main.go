package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	cleanUpOnSignals()
	if len(os.Args) > 1 {
		os.Exit(runCLIMain(os.Args[1:]))
	}
	reader := bufio.NewReader(os.Stdin)

	defer func() {
		if r := recover(); r != nil {
			switch r.(type) {
			case errInputClosed:
				fmt.Println("\n[*] Input closed. Exiting PQPG.")
			case errQuit:
				fmt.Println("[*] Exiting PQPG.")
			default:
				panic(r)
			}
		}
	}()

	runMenu(reader, mainMenu())
	fmt.Println("[*] Exiting PQPG.")
}
