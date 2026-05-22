package main

import (
	"context"
	"log"

	"github.ibm.com/citius/go-sdk/client/crypto"
	"github.ibm.com/citius/go-sdk/examples/resources"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

const cfgFile = "config.yaml"

var cryptoClient *crypto.Client

func init() {
	client, err := crypto.NewClientFromConfigFile(context.Background(), resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}
	cryptoClient = client
}

func main() {
	cryptoClient, err := crypto.NewClientFromConfigFile(context.Background(), resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("failed to create crypto client: %v", err)
	}

	// Example API calls
	// 1. Encryption
	encryptReq := crypto.NewEncryptRequest("test-key-name", []byte("example plaintext")).
		WithAeadParams(&types.AeadEncryptParams{
			Aad: []byte("test-aad"),
		})
	res, err := cryptoClient.Encrypt(context.Background(), encryptReq)
	if err != nil {
		log.Fatalf("error while calling Encrypt: %v", err)
	}

	// 2. Decryption
	decryptReq := crypto.NewDecryptRequest("test-key-name", res.Ciphertext, res.Metadata).
		WithAeadParams(&types.AeadEncryptParams{
			Aad: []byte("test-aad"),
		})
	_, err = cryptoClient.Decrypt(context.Background(), decryptReq)
}
