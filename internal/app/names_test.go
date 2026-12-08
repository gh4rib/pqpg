package app

import "testing"

func TestPGPKeyDir(t *testing.T) {
	for in, want := range map[string]string{
		"Alice Smith":      "Alice_Smith_openpgp_keys",
		"../../etc/passwd": "etcpasswd_openpgp_keys",
		"..":               "openpgp_openpgp_keys",
		"":                 "openpgp_openpgp_keys",
		"a/b\\c":           "abc_openpgp_keys",
		"Ålesund-2.0":      "Ålesund-2.0_openpgp_keys",
	} {
		if got := PGPKeyDir(in); got != want {
			t.Errorf("PGPKeyDir(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPGPDecryptedName(t *testing.T) {
	for in, want := range map[string]string{
		"dir/report.pdf.pgp": "decrypted_report.pdf",
		"a.gpg":              "decrypted_a",
		"msg.asc":            "decrypted_msg",
		".pgp":               "decrypted_.pgp",
		"plain":              "decrypted_plain",
	} {
		if got := PGPDecryptedName(in); got != want {
			t.Errorf("PGPDecryptedName(%q) = %q, want %q", in, got, want)
		}
	}
}
