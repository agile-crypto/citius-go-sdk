package streamingcrypto

import (
	"context"

	"github.com/agile-crypto/go-sdk/gen/go/api/messages"
)

// ── EncryptSession ────────────────────────────────────────────────────────────

// EncryptSession represents an in-progress multi-part encryption operation.
type EncryptSession struct {
	client      *Client
	operationId string
	initResp    *messages.EncryptInitResponse
}

func (s *EncryptSession) Update(ctx context.Context, chunk []byte) (*messages.EncryptUpdateResponse, error) {
	return s.client.grpc.EncryptUpdate(ctx, &messages.EncryptUpdateRequest{
		OperationId:    s.operationId,
		PlaintextChunk: chunk,
	})
}

func (s *EncryptSession) Final(ctx context.Context) (*messages.EncryptFinalResponse, error) {
	return s.client.grpc.EncryptFinal(ctx, &messages.EncryptFinalRequest{OperationId: s.operationId})
}

// ── DecryptSession ────────────────────────────────────────────────────────────

// DecryptSession represents an in-progress multi-part decryption operation.
type DecryptSession struct {
	client      *Client
	operationId string
	initResp    *messages.DecryptInitResponse
}

func (s *DecryptSession) Update(ctx context.Context, chunk []byte) (*messages.DecryptUpdateResponse, error) {
	return s.client.grpc.DecryptUpdate(ctx, &messages.DecryptUpdateRequest{
		OperationId:     s.operationId,
		CiphertextChunk: chunk,
	})
}

func (s *DecryptSession) Final(ctx context.Context) (*messages.DecryptFinalResponse, error) {
	return s.client.grpc.DecryptFinal(ctx, &messages.DecryptFinalRequest{OperationId: s.operationId})
}

// ── SignSession ───────────────────────────────────────────────────────────────

// SignSession represents an in-progress multi-part signing operation.
type SignSession struct {
	client      *Client
	operationId string
	initResp    *messages.SignInitResponse
}

func (s *SignSession) Update(ctx context.Context, chunk []byte) (*messages.SignUpdateResponse, error) {
	return s.client.grpc.SignUpdate(ctx, &messages.SignUpdateRequest{
		OperationId: s.operationId,
		DataChunk:   chunk,
	})
}

func (s *SignSession) Final(ctx context.Context) (*messages.SignFinalResponse, error) {
	return s.client.grpc.SignFinal(ctx, &messages.SignFinalRequest{OperationId: s.operationId})
}

// ── VerifySession ─────────────────────────────────────────────────────────────

// VerifySession represents an in-progress multi-part verification operation.
type VerifySession struct {
	client      *Client
	operationId string
	initResp    *messages.VerifyInitResponse
}

func (s *VerifySession) Update(ctx context.Context, chunk []byte) (*messages.VerifyUpdateResponse, error) {
	return s.client.grpc.VerifyUpdate(ctx, &messages.VerifyUpdateRequest{
		OperationId: s.operationId,
		DataChunk:   chunk,
	})
}

func (s *VerifySession) Final(ctx context.Context, signature []byte) (*messages.VerifyFinalResponse, error) {
	return s.client.grpc.VerifyFinal(ctx, &messages.VerifyFinalRequest{
		OperationId: s.operationId,
		Signature:   signature,
	})
}

// ── DigestSession ─────────────────────────────────────────────────────────────

// DigestSession represents an in-progress multi-part digest operation.
type DigestSession struct {
	client      *Client
	operationId string
	initResp    *messages.DigestInitResponse
}

func (s *DigestSession) Update(ctx context.Context, chunk []byte) (*messages.DigestUpdateResponse, error) {
	return s.client.grpc.DigestUpdate(ctx, &messages.DigestUpdateRequest{
		OperationId: s.operationId,
		DataChunk:   chunk,
	})
}

// DigestKey feeds a key into the digest (e.g. for HMAC-style constructions).
func (s *DigestSession) DigestKey(ctx context.Context, keyName string) (*messages.DigestKeyResponse, error) {
	return s.client.grpc.DigestKey(ctx, &messages.DigestKeyRequest{
		OperationId: s.operationId,
		KeyName:     keyName,
	})
}

func (s *DigestSession) Final(ctx context.Context) (*messages.DigestFinalResponse, error) {
	return s.client.grpc.DigestFinal(ctx, &messages.DigestFinalRequest{OperationId: s.operationId})
}

// ── XofSession ────────────────────────────────────────────────────────────────

// XofSession represents an in-progress multi-part XOF operation.
type XofSession struct {
	client      *Client
	operationId string
	initResp    *messages.XofInitResponse
}

func (s *XofSession) Update(ctx context.Context, chunk []byte) (*messages.XofUpdateResponse, error) {
	return s.client.grpc.XofUpdate(ctx, &messages.XofUpdateRequest{
		OperationId: s.operationId,
		DataChunk:   chunk,
	})
}

func (s *XofSession) Final(ctx context.Context) (*messages.XofFinalResponse, error) {
	return s.client.grpc.XofFinal(ctx, &messages.XofFinalRequest{OperationId: s.operationId})
}

// ── EncryptMessageSession ─────────────────────────────────────────────────────

// EncryptMessageSession represents an in-progress multi-part AEAD message
// encryption operation.
type EncryptMessageSession struct {
	client      *Client
	operationId string
	initResp    *messages.EncryptMessageInitResponse
}

func (s *EncryptMessageSession) Begin(ctx context.Context, associatedData []byte) (*messages.EncryptMessageBeginResponse, error) {
	return s.client.grpc.EncryptMessageBegin(ctx, &messages.EncryptMessageBeginRequest{
		OperationId:    s.operationId,
		AssociatedData: associatedData,
	})
}

func (s *EncryptMessageSession) Next(ctx context.Context, chunk []byte) (*messages.EncryptMessageNextResponse, error) {
	return s.client.grpc.EncryptMessageNext(ctx, &messages.EncryptMessageNextRequest{
		OperationId:    s.operationId,
		PlaintextChunk: chunk,
	})
}

func (s *EncryptMessageSession) Final(ctx context.Context) (*messages.EncryptMessageFinalResponse, error) {
	return s.client.grpc.EncryptMessageFinal(ctx, &messages.EncryptMessageFinalRequest{OperationId: s.operationId})
}

// ── DecryptMessageSession ─────────────────────────────────────────────────────

// DecryptMessageSession represents an in-progress multi-part AEAD message
// decryption operation.
type DecryptMessageSession struct {
	client      *Client
	operationId string
	initResp    *messages.DecryptMessageInitResponse
}

func (s *DecryptMessageSession) Begin(ctx context.Context, associatedData []byte) (*messages.DecryptMessageBeginResponse, error) {
	return s.client.grpc.DecryptMessageBegin(ctx, &messages.DecryptMessageBeginRequest{
		OperationId:    s.operationId,
		AssociatedData: associatedData,
	})
}

func (s *DecryptMessageSession) Next(ctx context.Context, chunk []byte) (*messages.DecryptMessageNextResponse, error) {
	return s.client.grpc.DecryptMessageNext(ctx, &messages.DecryptMessageNextRequest{
		OperationId:     s.operationId,
		CiphertextChunk: chunk,
	})
}

func (s *DecryptMessageSession) Final(ctx context.Context) (*messages.DecryptMessageFinalResponse, error) {
	return s.client.grpc.DecryptMessageFinal(ctx, &messages.DecryptMessageFinalRequest{OperationId: s.operationId})
}

// ── SignMessageSession ────────────────────────────────────────────────────────

// SignMessageSession represents an in-progress multi-part message signing
// operation.
type SignMessageSession struct {
	client      *Client
	operationId string
	initResp    *messages.SignMessageInitResponse
}

func (s *SignMessageSession) Begin(ctx context.Context) (*messages.SignMessageBeginResponse, error) {
	return s.client.grpc.SignMessageBegin(ctx, &messages.SignMessageBeginRequest{OperationId: s.operationId})
}

func (s *SignMessageSession) Next(ctx context.Context, chunk []byte) (*messages.SignMessageNextResponse, error) {
	return s.client.grpc.SignMessageNext(ctx, &messages.SignMessageNextRequest{
		OperationId:  s.operationId,
		MessageChunk: chunk,
	})
}

func (s *SignMessageSession) Final(ctx context.Context) (*messages.SignMessageFinalResponse, error) {
	return s.client.grpc.SignMessageFinal(ctx, &messages.SignMessageFinalRequest{OperationId: s.operationId})
}

// ── VerifyMessageSession ──────────────────────────────────────────────────────

// VerifyMessageSession represents an in-progress multi-part message
// verification operation.
type VerifyMessageSession struct {
	client      *Client
	operationId string
	initResp    *messages.VerifyMessageInitResponse
}

func (s *VerifyMessageSession) Begin(ctx context.Context) (*messages.VerifyMessageBeginResponse, error) {
	return s.client.grpc.VerifyMessageBegin(ctx, &messages.VerifyMessageBeginRequest{OperationId: s.operationId})
}

func (s *VerifyMessageSession) Next(ctx context.Context, chunk []byte) (*messages.VerifyMessageNextResponse, error) {
	return s.client.grpc.VerifyMessageNext(ctx, &messages.VerifyMessageNextRequest{
		OperationId:  s.operationId,
		MessageChunk: chunk,
	})
}

func (s *VerifyMessageSession) Final(ctx context.Context, signature []byte) (*messages.VerifyMessageFinalResponse, error) {
	return s.client.grpc.VerifyMessageFinal(ctx, &messages.VerifyMessageFinalRequest{
		OperationId: s.operationId,
		Signature:   signature,
	})
}
