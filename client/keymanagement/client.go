package keymanagement

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"google.golang.org/grpc"
)

// Client wraps the KeyManagementService gRPC client.
type Client struct {
	grpc services.KeyManagementServiceClient
}

// NewClientFromConfig constructs a Client from a resolved service config.
// tokenProvider may be nil; if nil and cfg.Auth.Enabled, a static token is used.
func NewClientFromConfig(cfg *config.Service, tokenProvider auth.TokenProvider) (*Client, error) {
	conn, err := dial.Connect(cfg, tokenProvider)
	if err != nil {
		return nil, err
	}
	return NewClient(conn), nil
}

// NewClient constructs a Client from an existing gRPC connection.
func NewClient(conn grpc.ClientConnInterface) *Client {
	return &Client{grpc: services.NewKeyManagementServiceClient(conn)}
}

func (c *Client) CreateKey(ctx context.Context, req *CreateKeyRequest) (*messages.CreateKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	return c.grpc.CreateKey(ctx, req0)
}

func (c *Client) ReadKey(ctx context.Context, req *ReadKeyRequest) (*messages.ReadKeyResponse, error) {
	return c.grpc.ReadKey(ctx, req.build())
}

func (c *Client) ListKeys(ctx context.Context, req *ListKeysRequest) (*messages.ListKeysResponse, error) {
	return c.grpc.ListKeys(ctx, req.build())
}

func (c *Client) DeleteKey(ctx context.Context, req *DeleteKeyRequest) (*messages.DeleteKeyResponse, error) {
	return c.grpc.DeleteKey(ctx, req.build())
}

func (c *Client) RotateKey(ctx context.Context, req *RotateKeyRequest) (*messages.RotateKeyResponse, error) {
	return c.grpc.RotateKey(ctx, req.build())
}

func (c *Client) TransformKey(ctx context.Context, req *TransformKeyRequest) (*messages.TransformKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	return c.grpc.TransformKey(ctx, req0)
}

func (c *Client) UpdateKeyPolicy(ctx context.Context, req *UpdateKeyPolicyRequest) (*messages.UpdateKeyPolicyResponse, error) {
	return c.grpc.UpdateKeyPolicy(ctx, req.build())
}

func (c *Client) MigrateKey(ctx context.Context, req *MigrateKeyRequest) (*messages.MigrateKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	return c.grpc.MigrateKey(ctx, req0)
}

func (c *Client) ValidateKeyOperation(ctx context.Context, req *ValidateKeyOperationRequest) (*messages.ValidateKeyOperationResponse, error) {
	return c.grpc.ValidateKeyOperation(ctx, req.build())
}

func (c *Client) ExportKey(ctx context.Context, req *ExportKeyRequest) (*messages.ExportKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	return c.grpc.ExportKey(ctx, req0)
}

func (c *Client) ImportKey(ctx context.Context, req *ImportKeyRequest) (*messages.ImportKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	return c.grpc.ImportKey(ctx, req0)
}
