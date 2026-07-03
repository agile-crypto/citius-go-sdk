package streamingcrypto

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/api/messages"
	"github.ibm.com/citius/go-sdk/gen/go/api/services"
	"google.golang.org/grpc"
)

// Client wraps the StreamingCryptoService gRPC client.
type Client struct {
	grpc services.StreamingCryptoServiceClient
}

// NewClientFromConfig constructs a Client from a resolved service config.
func NewClientFromConfig(cfg *config.ServiceConfig, tokenProvider auth.TokenProvider) (*Client, error) {
	conn, err := dial.Connect(cfg, tokenProvider)
	if err != nil {
		return nil, err
	}
	return NewClient(conn), nil
}

// NewClient constructs a Client from an existing gRPC connection.
func NewClient(conn grpc.ClientConnInterface) *Client {
	return &Client{grpc: services.NewStreamingCryptoServiceClient(conn)}
}

// ── Encrypt sessions ──────────────────────────────────────────────────────────

// NewEncryptSession initialises a multi-part encryption operation.
func (c *Client) NewEncryptSession(ctx context.Context, req *EncryptInitRequest) (*EncryptSession, error) {
	resp, err := c.grpc.EncryptInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &EncryptSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// NewDecryptSession initialises a multi-part decryption operation.
func (c *Client) NewDecryptSession(ctx context.Context, req *DecryptInitRequest) (*DecryptSession, error) {
	resp, err := c.grpc.DecryptInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &DecryptSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// ── Sign sessions ─────────────────────────────────────────────────────────────

// NewSignSession initialises a multi-part signing operation.
func (c *Client) NewSignSession(ctx context.Context, req *SignInitRequest) (*SignSession, error) {
	resp, err := c.grpc.SignInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &SignSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// NewVerifySession initialises a multi-part verification operation.
func (c *Client) NewVerifySession(ctx context.Context, req *VerifyInitRequest) (*VerifySession, error) {
	resp, err := c.grpc.VerifyInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &VerifySession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// ── Digest sessions ───────────────────────────────────────────────────────────

// NewDigestSession initialises a multi-part digest operation.
func (c *Client) NewDigestSession(ctx context.Context, req *DigestInitRequest) (*DigestSession, error) {
	resp, err := c.grpc.DigestInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &DigestSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// NewXofSession initialises a multi-part XOF operation.
func (c *Client) NewXofSession(ctx context.Context, req *XofInitRequest) (*XofSession, error) {
	resp, err := c.grpc.XofInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &XofSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// ── EncryptMessage sessions ───────────────────────────────────────────────────

// NewEncryptMessageSession initialises a multi-part AEAD message encryption operation.
func (c *Client) NewEncryptMessageSession(ctx context.Context, req *EncryptMessageInitRequest) (*EncryptMessageSession, error) {
	resp, err := c.grpc.EncryptMessageInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &EncryptMessageSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// NewDecryptMessageSession initialises a multi-part AEAD message decryption operation.
func (c *Client) NewDecryptMessageSession(ctx context.Context, req *DecryptMessageInitRequest) (*DecryptMessageSession, error) {
	resp, err := c.grpc.DecryptMessageInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &DecryptMessageSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// ── SignMessage sessions ───────────────────────────────────────────────────────

// NewSignMessageSession initialises a multi-part message signing operation.
func (c *Client) NewSignMessageSession(ctx context.Context, req *SignMessageInitRequest) (*SignMessageSession, error) {
	resp, err := c.grpc.SignMessageInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &SignMessageSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// NewVerifyMessageSession initialises a multi-part message verification operation.
func (c *Client) NewVerifyMessageSession(ctx context.Context, req *VerifyMessageInitRequest) (*VerifyMessageSession, error) {
	resp, err := c.grpc.VerifyMessageInit(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return &VerifyMessageSession{client: c, operationId: req.inner.OperationId, initResp: resp}, nil
}

// ── Single-shot passthrough (EncryptMessage / DecryptMessage / SignMessage / VerifyMessage) ──

func (c *Client) EncryptMessage(ctx context.Context, req *EncryptMessageRequest) (*messages.EncryptMessageResponse, error) {
	return c.grpc.EncryptMessage(ctx, req.build())
}

func (c *Client) DecryptMessage(ctx context.Context, req *DecryptMessageRequest) (*messages.DecryptMessageResponse, error) {
	return c.grpc.DecryptMessage(ctx, req.build())
}

func (c *Client) SignMessage(ctx context.Context, req *SignMessageRequest) (*messages.SignMessageResponse, error) {
	return c.grpc.SignMessage(ctx, req.build())
}

func (c *Client) VerifyMessage(ctx context.Context, req *VerifyMessageRequest) (*messages.VerifyMessageResponse, error) {
	return c.grpc.VerifyMessage(ctx, req.build())
}

// ── Hybrid streaming operations ───────────────────────────────────────────────

func (c *Client) DigestEncryptUpdate(ctx context.Context, req *DigestEncryptUpdateRequest) (*messages.DigestEncryptUpdateResponse, error) {
	return c.grpc.DigestEncryptUpdate(ctx, req.build())
}

func (c *Client) DecryptDigestUpdate(ctx context.Context, req *DecryptDigestUpdateRequest) (*messages.DecryptDigestUpdateResponse, error) {
	return c.grpc.DecryptDigestUpdate(ctx, req.build())
}

func (c *Client) SignEncryptUpdate(ctx context.Context, req *SignEncryptUpdateRequest) (*messages.SignEncryptUpdateResponse, error) {
	return c.grpc.SignEncryptUpdate(ctx, req.build())
}

func (c *Client) DecryptVerifyUpdate(ctx context.Context, req *DecryptVerifyUpdateRequest) (*messages.DecryptVerifyUpdateResponse, error) {
	return c.grpc.DecryptVerifyUpdate(ctx, req.build())
}
