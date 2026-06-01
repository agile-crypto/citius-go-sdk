package main

import (
	"context"
	"log"

	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/client/crypto"
	"github.ibm.com/citius/go-sdk/client/keymanagement"
	"github.ibm.com/citius/go-sdk/examples/resources"
)

const cfgFile = "mtls-config.yaml"

var cryptoClient *crypto.Client

func init() {
	client, err := crypto.NewClientFromConfigFile(context.Background(), resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	cryptoClient = client
}

func main() {
	ctx := context.Background()
	cryptoClient, err := crypto.NewClientFromConfigFile(ctx, resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}

	// Example API calls
	// 1. Encryption
	encryptReq := crypto.NewEncryptRequest("test-key-name", []byte("example plaintext")).
		WithAeadParams([]byte("test-aad"))
	res, err := cryptoClient.Encrypt(ctx, encryptReq)
	if err != nil {
		log.Fatalf("failed to encrypt: %v", err)
	}

	// 2. Decryption
	decryptReq := crypto.NewDecryptRequest("test-key-name", res.Ciphertext(), res.Metadata()).
		WithAeadParams([]byte("test-aad"))
	_, err = cryptoClient.Decrypt(ctx, decryptReq)

	// 3. Key creation
	kmClient, err := keymanagement.NewClientFromConfigFile(ctx, resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create key management client: %v", err)
	}

	createReq := keymanagement.NewCreateKeyRequest("test-key-name", "example-policy", scope.AeadStandard)
	_, err = kmClient.CreateKey(ctx, createReq)
	if err != nil {
		log.Fatalf("failed to create key: %v", err)
	}

	// 4. Transform key
	transformReq := keymanagement.NewTransformKeyRequest("test-key-name", scope.AeadStandard)
	_, err = kmClient.TransformKey(ctx, transformReq)
	if err != nil {
		log.Fatalf("failed to transform key: %v", err)
	}
}
