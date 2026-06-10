package main

import (
	"context"
	"log"

	"github.ibm.com/citius/go-sdk/client/common/scope"
	"github.ibm.com/citius/go-sdk/client/crypto"
	"github.ibm.com/citius/go-sdk/client/keymanagement"
)

func create_key_signature_with_context(ctx context.Context, keyName string, policyName string) {
	// 1. Create key
	createReq := keymanagement.NewCreateKeyRequest(keyName, policyName, scope.SignatureWithContext)
	_, err := kmClient.CreateKey(ctx, createReq)
	if err != nil {
		log.Fatalf("failed to create key: %v", err)
	}
}

func sign_once(ctx context.Context, keyName string, message []byte, context []byte) ([]byte, *crypto.Metadata) {
	// 2. Signature
	signReq := crypto.NewSignRequest(keyName, message).
		WithContextParams(context)
	signResp, err := cryptoClient.Sign(ctx, signReq)
	if err != nil {
		log.Fatalf("failed to sign: %v", err)
	}
	sig := signResp.Signature()
	metadata := signResp.Metadata()
	return sig, metadata
}

func verify_once(ctx context.Context, keyName string, message []byte, context []byte, sig []byte, metadata *crypto.Metadata) {
	// 3. Verification
	verifyReq := crypto.NewVerifyRequest(keyName, message, sig, metadata).
		WithContextParams(context)
	_, err := cryptoClient.Verify(ctx, verifyReq)
	if err != nil {
		log.Fatalf("failed to verify: %v", err)
	}
}

func transform_key(ctx context.Context, keyName string, newTemplate string) {
	// 4. Transform key
	transformReq := keymanagement.NewTransformKeyRequest(keyName, scope.SignatureWithContext).
		WithTemplateID(newTemplate)
	_, err := kmClient.TransformKey(ctx, transformReq)
	if err != nil {
		log.Fatalf("failed to transform key: %v", err)
	}
}
