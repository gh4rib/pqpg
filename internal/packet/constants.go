package packet

// File extensions of stateful signatures.
const (
	ExtLMS  = ".lms_sig"
	ExtXMSS = ".xmss_sig"
)

const (
	OuterHeaderBoundary = "-----BEGIN PQC OUTER ENVELOPE-----"
	InnerHeaderBoundary = "-----BEGIN PQC INNER METADATA-----"
	PayloadBoundary     = "-----BEGIN PQC PAYLOAD-----"
	SignatureBoundary   = "-----BEGIN PQC SIGNATURE-----"
	EndBoundary         = "-----END PQC MESSAGE-----"
	ChunkSize           = 64 * 1024
	InnerHeaderSize     = 1024
	SaltSize            = 32
	MsgIDSize           = 32
	XOFDeriveSize       = 64
)

const (
	VaultKeyExpansionVersion = "PQPG-Vault-Key-Expansion-v1"
	VaultHeaderBoundary      = "-----BEGIN PQPG VAULT METADATA-----"
	VaultPayloadBoundary     = "-----BEGIN PQPG VAULT PAYLOAD-----"
	VaultEndBoundary         = "-----END PQPG VAULT-----"
)
