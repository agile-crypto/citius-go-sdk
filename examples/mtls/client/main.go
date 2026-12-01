package main

import (
	"context"
	"log"

	"github.com/agile-crypto/citius-go-sdk-examples/mtls/resources"
	"github.com/agile-crypto/citius-go-sdk/client/common/scope"
	"github.com/agile-crypto/citius-go-sdk/client/crypto"
	"github.com/agile-crypto/citius-go-sdk/client/keymanagement"
)

const cfgFile = "mtls-config.yaml"

var (
	cryptoClient *crypto.Client
	kmClient     *keymanagement.Client
)

func init() {
	client, err := crypto.NewClientFromConfigFile(context.Background(), resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	cryptoClient = client
	kmClient, err = keymanagement.NewClientFromConfigFile(context.Background(), resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create key management client: %v", err)
	}
}

func main() {
	ctx := context.Background()
	// Example API calls
	// 1. Create key
	createReq := keymanagement.NewCreateKeyRequest("test-key-name", "example-policy", scope.AeadStandard)
	_, err := kmClient.CreateKey(ctx, createReq)
	if err != nil {
		log.Fatalf("failed to create key: %v", err)
	}

	// 2. Encryption
	encryptReq := crypto.NewEncryptRequest("test-key-name", []byte("example plaintext")).
		WithAeadParams([]byte("test-aad"))
	_, err = cryptoClient.Encrypt(ctx, encryptReq)
	if err != nil {
		log.Fatalf("failed to encrypt: %v", err)
	}

	// 3. Decryption
	decryptReq := crypto.NewDecryptRequest("test-key-name", []byte("example ciphertext"), &crypto.Metadata{}).
		WithAeadParams([]byte("test-aad"))
	_, err = cryptoClient.Decrypt(ctx, decryptReq)
	if err != nil {
		log.Fatalf("failed to decrypt: %v", err)
	}

	// 4. Transform key
	transformReq := keymanagement.NewTransformKeyRequest("test-key-name", scope.AeadStandard)
	_, err = kmClient.TransformKey(ctx, transformReq)
	if err != nil {
		log.Fatalf("failed to transform key: %v", err)
	}
}
