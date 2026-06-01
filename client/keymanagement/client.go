package keymanagement

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"google.golang.org/grpc"
)

// Client wraps the KeyManagementService gRPC client.
type Client struct {
	grpc services.KeyManagementServiceClient
}

// NewClientFromConfig constructs a Client from a resolved service config.
// tokenProvider may be nil; if nil and cfg.Auth.Enabled, a static token is used.
func NewClientFromConfig(cfg *config.ServiceConfig, tokenProvider auth.TokenProvider) (*Client, error) {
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

func (c *Client) CreateKey(ctx context.Context, req *CreateKeyRequest) (*CreateKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	r, err := c.grpc.CreateKey(ctx, req0)
	if err != nil {
		return nil, err
	}
	return createKeyResponseFromProto(r)
}

func (c *Client) ReadKey(ctx context.Context, req *ReadKeyRequest) (*ReadKeyResponse, error) {
	r, err := c.grpc.ReadKey(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return readKeyResponseFromProto(r)
}

func (c *Client) ListKeys(ctx context.Context, req *ListKeysRequest) (*ListKeysResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	r, err := c.grpc.ListKeys(ctx, req0)
	if err != nil {
		return nil, err
	}
	return listKeysResponseFromProto(r)
}

func (c *Client) DeleteKey(ctx context.Context, req *DeleteKeyRequest) (*DeleteKeyResponse, error) {
	r, err := c.grpc.DeleteKey(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return deleteKeyResponseFromProto(r), nil
}

func (c *Client) RotateKey(ctx context.Context, req *RotateKeyRequest) (*RotateKeyResponse, error) {
	r, err := c.grpc.RotateKey(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return rotateKeyResponseFromProto(r)
}

func (c *Client) TransformKey(ctx context.Context, req *TransformKeyRequest) (*TransformKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	r, err := c.grpc.TransformKey(ctx, req0)
	if err != nil {
		return nil, err
	}
	return transformKeyResponseFromProto(r)
}

func (c *Client) UpdateKeyPolicy(ctx context.Context, req *UpdateKeyPolicyRequest) (*UpdateKeyPolicyResponse, error) {
	r, err := c.grpc.UpdateKeyPolicy(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return updateKeyPolicyResponseFromProto(r)
}

func (c *Client) MigrateKey(ctx context.Context, req *MigrateKeyRequest) (*MigrateKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	r, err := c.grpc.MigrateKey(ctx, req0)
	if err != nil {
		return nil, err
	}
	return migrateKeyResponseFromProto(r)
}

func (c *Client) ValidateKeyOperation(ctx context.Context, req *ValidateKeyOperationRequest) (*ValidateKeyOperationResponse, error) {
	r, err := c.grpc.ValidateKeyOperation(ctx, req.build())
	if err != nil {
		return nil, err
	}
	return validateKeyOperationResponseFromProto(r)
}

func (c *Client) ExportKey(ctx context.Context, req *ExportKeyRequest) (*ExportKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	r, err := c.grpc.ExportKey(ctx, req0)
	if err != nil {
		return nil, err
	}
	return exportKeyResponseFromProto(r)
}

func (c *Client) ImportKey(ctx context.Context, req *ImportKeyRequest) (*ImportKeyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, err
	}
	r, err := c.grpc.ImportKey(ctx, req0)
	if err != nil {
		return nil, err
	}
	return importKeyResponseFromProto(r)
}
