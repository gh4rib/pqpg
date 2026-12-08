package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	reader := bufio.NewReader(os.Stdin)

	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(errInputClosed); !ok {
				panic(r)
			}
			fmt.Println("\n[*] Input closed. Exiting PQPG.")
		}
	}()

	runMenu(reader, mainMenu())
	fmt.Println("[*] Exiting PQPG.")
}
