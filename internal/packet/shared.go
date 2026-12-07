package packet

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/gh4rib/pqpg/internal/crypto"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

type SharedMetadata struct {
	AEADSuite      string   `json:"aead_suite"`
	Compression    string   `json:"compression"`
	XOFSuite       string   `json:"xof_suite"`
	Nonce          []byte   `json:"nonce"`
	VSSCommitments []string `json:"vss_commitments"`
}

func SharedVaultLock(in io.Reader, out io.Writer, aeadSuite, xofSuite, compression string, parts, threshold int) ([]string, error) {
	if threshold > parts || threshold < 2 {
		return nil, errors.New("invalid VSS parameters")
	}

	registry := crypto.NewRegistry()
	aead, err := registry.GetAEAD(aeadSuite)
	if err != nil {
		return nil, err
	}

	suite := edwards25519.NewBlakeSHA256Ed25519()

	coeffs := make([]kyber.Scalar, threshold)
	for i := range coeffs {
		coeffs[i] = suite.Scalar().Pick(suite.RandomStream())
	}
	secretScalar := coeffs[0]

	secBytes, err := secretScalar.MarshalBinary()
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(secBytes) // HYGIENE

	xof, err := registry.GetXOF(xofSuite)
	if err != nil {
		return nil, err
	}

	// DYNAMIC KEY SIZING
	msgKey := xof.Derive(secBytes, aead.KeySize())
	defer crypto.Wipe(msgKey) // HYGIENE

	var commitments []string
	for _, c := range coeffs {
		pt := suite.Point().Mul(c, nil)
		ptBytes, err := pt.MarshalBinary()
		if err != nil {
			return nil, err
		}
		commitments = append(commitments, base64.StdEncoding.EncodeToString(ptBytes))
	}

	var encodedShares []string
	for i := 1; i <= parts; i++ {
		x := suite.Scalar().SetInt64(int64(i))
		y := suite.Scalar().Zero()

		for j := threshold - 1; j >= 0; j-- {
			y.Mul(y, x).Add(y, coeffs[j])
		}

		yBytes, err := y.MarshalBinary()
		if err != nil {
			return nil, err
		}
		encodedShares = append(encodedShares, fmt.Sprintf("%d.%s", i, base64.StdEncoding.EncodeToString(yBytes)))
	}

	baseNonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(baseNonce); err != nil {
		return nil, err
	}

	compressed, err := compressReader(compression, in)
	if err != nil {
		return nil, err
	}
	defer compressed.Close()

	metadata := SharedMetadata{
		AEADSuite:      aeadSuite,
		Compression:    compression,
		Nonce:          baseNonce,
		XOFSuite:       xofSuite,
		VSSCommitments: commitments,
	}
	metaBytes, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(out, "%s\n%s\n%s\n", SharedHeaderBoundary, base64.StdEncoding.EncodeToString(metaBytes), SharedPayloadBoundary); err != nil {
		return nil, err
	}

	if err := sealChunks(compressed, out, aead, msgKey, baseNonce, nil, nil); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(out, "%s\n", SharedEndBoundary); err != nil {
		return nil, err
	}
	return encodedShares, nil
}

func SharedVaultUnlock(in io.Reader, out io.Writer, encodedShares []string) error {
	registry := crypto.NewRegistry()
	reader := bufio.NewReader(in)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return errors.New("invalid file: missing outer boundary")
		}
		if strings.TrimSpace(line) == SharedHeaderBoundary {
			break
		}
	}

	metaB64, _ := reader.ReadString('\n')
	metaBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(metaB64))
	if err != nil {
		return errors.New("corrupt shared vault header encoding")
	}
	var metadata SharedMetadata
	if err := json.Unmarshal(metaBytes, &metadata); err != nil {
		return err
	}

	payloadBoundary, _ := reader.ReadString('\n')
	if strings.TrimSpace(payloadBoundary) != SharedPayloadBoundary {
		return errors.New("invalid file structure")
	}

	suite := edwards25519.NewBlakeSHA256Ed25519()

	// The commitments come from the (unauthenticated) header: each must be
	// a valid point, and there must be at least two (threshold >= 2).
	if len(metadata.VSSCommitments) < 2 {
		return errors.New("corrupt shared vault header: too few VSS commitments")
	}
	var C []kyber.Point
	for _, cB64 := range metadata.VSSCommitments {
		b, err := base64.StdEncoding.DecodeString(cB64)
		if err != nil {
			return errors.New("corrupt shared vault header: bad commitment encoding")
		}
		pt := suite.Point()
		if err := pt.UnmarshalBinary(b); err != nil {
			return errors.New("corrupt shared vault header: commitment is not a valid point")
		}
		C = append(C, pt)
	}
	if len(encodedShares) < len(C) {
		return fmt.Errorf("this vault needs at least %d shares, got %d", len(C), len(encodedShares))
	}

	var xs []kyber.Scalar
	var ys []kyber.Scalar
	seen := map[int64]bool{}

	for i, shareStr := range encodedShares {
		parts := strings.Split(strings.TrimSpace(shareStr), ".")
		if len(parts) != 2 {
			return fmt.Errorf("CRITICAL: Share %d is structurally invalid", i+1)
		}

		// Share indexes are 1..n; 0 would be the secret itself, and a
		// repeated index would divide by zero in the interpolation.
		xInt, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || xInt < 1 {
			return fmt.Errorf("CRITICAL: Share %d has an invalid index", i+1)
		}
		if seen[xInt] {
			return fmt.Errorf("CRITICAL: Share %d repeats share index %d", i+1, xInt)
		}
		seen[xInt] = true
		x := suite.Scalar().SetInt64(xInt)

		yBytes, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return fmt.Errorf("CRITICAL: Share %d is structurally invalid", i+1)
		}
		y := suite.Scalar()
		if err := y.UnmarshalBinary(yBytes); err != nil {
			return fmt.Errorf("CRITICAL: Share %d is not a valid scalar", i+1)
		}

		lhs := suite.Point().Mul(y, nil)
		rhs := suite.Point().Null()
		xPow := suite.Scalar().SetInt64(1)

		for j := 0; j < len(C); j++ {
			term := suite.Point().Mul(xPow, C[j])
			rhs.Add(rhs, term)
			xPow.Mul(xPow, x)
		}

		if !lhs.Equal(rhs) {
			return fmt.Errorf("FELDMAN VSS ALARM: Share %d is a forgery! It does not belong to this vault", i+1)
		}

		xs = append(xs, x)
		ys = append(ys, y)
	}

	secret := suite.Scalar().Zero()
	for i := 0; i < len(xs); i++ {
		num := suite.Scalar().SetInt64(1)
		den := suite.Scalar().SetInt64(1)

		for j := 0; j < len(xs); j++ {
			if i == j {
				continue
			}
			negXj := suite.Scalar().Neg(xs[j])
			num.Mul(num, negXj)

			diff := suite.Scalar().Sub(xs[i], xs[j])
			den.Mul(den, diff)
		}

		li := suite.Scalar().Mul(num, suite.Scalar().Inv(den))
		term := suite.Scalar().Mul(ys[i], li)
		secret.Add(secret, term)
	}

	aead, err := registry.GetAEAD(metadata.AEADSuite)
	if err != nil {
		return fmt.Errorf("failed to load cipher suite: %w", err)
	}

	secBytes, err := secret.MarshalBinary()
	if err != nil {
		return err
	}
	defer crypto.Wipe(secBytes)

	xof, err := registry.GetXOF(metadata.XOFSuite)
	if err != nil {
		return fmt.Errorf("shared vault names an unsupported XOF: %w", err)
	}

	// DYNAMIC KEY SIZING
	msgKey := xof.Derive(secBytes, aead.KeySize())
	defer crypto.Wipe(msgKey)

	tempFile, err := os.CreateTemp("", "pqpg-shared-buffer-*")
	if err != nil {
		return fmt.Errorf("failed to allocate secure buffer: %v", err)
	}

	tempFileName := tempFile.Name()
	defer func() {
		tempFile.Close()
		os.Remove(tempFileName)
	}()

	decReader, decWriter := io.Pipe()
	defer decReader.Close()

	go func() {
		var loopErr error
		defer func() { decWriter.CloseWithError(loopErr) }()

		var chunkIndex uint64 = 0
		var prevPlaintext []byte

		for {
			line, err := reader.ReadString('\n')
			line = strings.TrimSpace(line)

			if line == SharedEndBoundary {
				data, ok := stripFinalPadding(prevPlaintext)
				if !ok {
					loopErr = errors.New("corrupt padding")
					return
				}
				decWriter.Write(data)
				break
			}
			if line == "" && err == nil {
				continue
			}
			if err != nil {
				loopErr = errors.New("unexpected EOF")
				return
			}

			ciphertext, err := base64.StdEncoding.DecodeString(line)
			if err != nil {
				loopErr = errors.New("corrupt ciphertext encoding")
				return
			}
			chunkNonce := buildChunkNonce(metadata.Nonce, chunkIndex)

			plaintext, err := aead.Open(msgKey, chunkNonce, ciphertext, nil)
			if err != nil {
				loopErr = errors.New("CRITICAL: Decryption failed. Master Key reconstructed incorrectly or chunk tampered")
				return
			}

			if prevPlaintext != nil {
				decWriter.Write(prevPlaintext)
			}
			prevPlaintext = plaintext
			chunkIndex++
		}
	}()

	extractErr := decompress(metadata.Compression, decReader, tempFile)
	if extractErr != nil {
		return fmt.Errorf("extraction aborted: %v", extractErr)
	}

	_, err = tempFile.Seek(0, 0)
	if err != nil {
		return err
	}
	_, errOut := io.Copy(out, tempFile)
	return errOut
}
