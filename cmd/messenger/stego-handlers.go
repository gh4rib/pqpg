package main

import (
	"bufio"
	"fmt"

	"github.com/gh4rib/pqpg/internal/app"
)

func handleStegoInject(reader *bufio.Reader) {
	fmt.Print("\nEnter path to the Encrypted Payload (e.g., outbox_msg.asc or .pq_vault): ")
	payloadPath := readInput(reader)
	fmt.Print("Enter path to Carrier File (Images: .png, .jpg | Audio: .wav, .aiff): ")
	carrierPath := readInput(reader)

	var format, kind string
	if app.IsAudioCarrier(carrierPath) {
		fmt.Println("\nSelect Lossless Output Format for Audio:")
		fmt.Println(" 1) WAV  (Universal PCM standard)")
		fmt.Println(" 2) AIFF (Apple uncompressed standard)")
		fmt.Print("Choice [1-2]: ")
		format, kind = "wav", "audio samples"
		if readInput(reader) == "2" {
			format = "aiff"
		}
	} else {
		fmt.Println("\nSelect Lossless Output Format for Image:")
		fmt.Println(" 1) PNG (smaller file, slower to make)")
		fmt.Println(" 2) BMP (large file, quickly made)")
		fmt.Print("Choice [1-2]: ")
		format, kind = "png", "image pixels"
		if readInput(reader) == "2" {
			format = "bmp"
		}
	}

	fmt.Println("[*] Hiding the payload in the least significant bits...")
	out, err := app.HideInCarrier(payloadPath, carrierPath, format)
	if err != nil {
		fmt.Printf("[-] Steganography failed: %v\n", err)
		return
	}
	fmt.Printf("\n[+] Payload hidden in the %s.\n", kind)
	fmt.Printf("[+] Saved to '%s'. The payload is hidden from a casual look only: analysis can find it,\n", out)
	fmt.Println("    and converting or compressing the file destroys it.")
}

func handleStegoExtract(reader *bufio.Reader) {
	fmt.Print("\nEnter path to the Steganographic Carrier (e.g., target_stego.png or track_stego.wav): ")
	carrierPath := readInput(reader)

	fmt.Println("[*] Scanning the carrier for a hidden payload...")
	out, err := app.ExtractFromCarrier(carrierPath)
	if err != nil {
		fmt.Printf("[-] Extraction failed. Reason: %v\n", err)
		return
	}
	fmt.Printf("\n[+] Hidden payload extracted.\n")
	fmt.Printf("[+] Payload saved to: %s. You may now decrypt it.\n", out)
}
