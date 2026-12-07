package main

import (
	"bufio"
	"fmt"

	"github.com/gh4rib/pqpg/internal/crypto"
	"github.com/gh4rib/pqpg/internal/identity"
	"github.com/gh4rib/pqpg/internal/phantom"
)

func handleImportContact(reader *bufio.Reader) {
	fmt.Print("\nEnter path to YOUR private folder (e.g., ./keys_alice/private): ")
	privPath := readInput(reader)

	fmt.Print("Enter Passphrase to unlock your private database: ")
	passphrase := string(readSecret(reader))

	// --- PHANTOM PIPELINE ---
	fmt.Println("\n[*] Negotiating ephemeral tmpfs mount with OS Kernel...")
	workspace, err := phantom.NewWorkspace()
	if err != nil {
		fmt.Printf("[-] Phantom Architecture initialization failed: %v\n", err)
		return
	}
	defer workspace.Destroy()

	fmt.Println("[*] Unpacking cryptographic identity directly into volatile memory...")
	err = phantom.UnlockVaultToRAM(privPath, workspace.MountPoint)
	if err != nil {
		fmt.Printf("[-] Failed to bridge vault to RAM: %v\n", err)
		return
	}

	myKr, err := identity.LoadKeyring(workspace.MountPoint, passphrase)
	if err != nil {
		fmt.Printf("[-] Access Denied: %v\n", err)
		return
	}

	fmt.Print("Enter path to the CONTACT'S public folder to import (e.g., ./keys_bob/public): ")
	pubPath := readInput(reader)

	contactProf, err := identity.LoadProfile(pubPath)
	if err != nil {
		fmt.Printf("[-] Failed to load contact profile: %v\n", err)
		return
	}

	registry := crypto.NewRegistry()
	xof, _ := registry.GetXOF(myKr.Profile.XOFSuite)
	xof.Write([]byte("PQPG-BoltDB-MasterKey"))
	xof.Write(myKr.KEMPrivKey)
	sessionKey := xof.Derive(nil, 32)

	sessionStore, err := identity.OpenSessionStore(workspace.MountPoint, sessionKey)
	if err != nil {
		fmt.Printf("[-] Failed to open database: %v\n", err)
		return
	}

	err = sessionStore.ImportContact(contactProf)

	// Release DB lock
	sessionStore.Close()

	if err != nil {
		fmt.Printf("[-] Failed to save contact to Address Book: %v\n", err)
		return
	}

	// --- SYNC STATE ---
	fmt.Println("[*] Synchronizing Address Book updates to persistent storage...")
	err = phantom.LockRAMToVault(workspace.MountPoint, privPath)
	if err != nil {
		fmt.Printf("[-] Warning: Failed to sync database back to SSD: %v\n", err)
		return
	}

	fmt.Printf("\n[+] SUCCESS! %s has been securely added to your Address Book.\n", contactProf.Name)
}
