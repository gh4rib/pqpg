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
		fmt.Println(" 1) PNG (Standard web footprint, compressed size, slower generation)")
		fmt.Println(" 2) BMP (Standard forensic footprint, massive size, instant generation)")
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
	fmt.Printf("\n[+] SUCCESS! Payload hidden in the %s.\n", kind)
	fmt.Printf("[+] Safely transmit '%s' across monitored networks.\n", out)
}

func handleStegoExtract(reader *bufio.Reader) {
	fmt.Print("\nEnter path to the Steganographic Carrier (e.g., target_stego.png or track_stego.wav): ")
	carrierPath := readInput(reader)

	fmt.Println("[*] Scanning the carrier for a hidden payload...")
	out, err := app.ExtractFromCarrier(carrierPath)
	if err != nil {
		fmt.Printf("[-] CRITICAL: Extraction failed. Reason: %v\n", err)
		return
	}
	fmt.Printf("\n[+] PAYLOAD EXTRACTED! Hidden data cleanly separated from carrier.\n")
	fmt.Printf("[+] Payload saved to: %s. You may now decrypt it.\n", out)
}
