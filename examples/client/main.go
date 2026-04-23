package main

import (
	"context"
	"log"
	"time"

	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/crypto"
	"github.ibm.com/citius/go-sdk/examples/resources"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

const cfgFile = "config.yaml"

func main() {
	// Setting up clients
	cfg, err := config.Load(resources.Path(cfgFile))
	if err != nil {
		log.Fatalf("error while loading configuration: %v", err)
	}
	if cfg.Crypto == nil {
		log.Fatalf("crypto service is not configured")
	}
	cryptoCfg := cfg.Resolve(cfg.Crypto)
	// static token from configuration file
	cryptoClient, err := crypto.NewClientFromConfig(cryptoCfg, nil)
	if err != nil {
		log.Fatalf("error while creating crypto client: %v", err)
	}

	var timeout time.Duration = 0
	if cryptoCfg.Timeout != "" {
		timeout, err = time.ParseDuration(cryptoCfg.Timeout)
		if err != nil {
			log.Fatalf("error while parsing timeout: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Example API calls
	// 1. Encryption
	encryptReq := crypto.NewEncryptRequest("test-key-name", []byte("example plaintext")).
		WithAeadParams(&types.AeadEncryptParams{
			Aad: []byte("test-aad"),
		})
	res, err := cryptoClient.Encrypt(ctx, encryptReq)
	if err != nil {
		log.Fatalf("error while calling Encrypt: %v", err)
	}

	// 2. Decryption
	decryptReq := crypto.NewDecryptRequest("test-key-name", res.Ciphertext, res.Metadata).
		WithAeadParams(&types.AeadEncryptParams{
			Aad: []byte("test-aad"),
		})
	_, err = cryptoClient.Decrypt(ctx, decryptReq)
}
