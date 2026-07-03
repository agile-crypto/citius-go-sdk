package keyestablishment

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/api/messages"
	"github.ibm.com/citius/go-sdk/gen/go/api/services"
	"google.golang.org/grpc"
)

// Client wraps the KeyEstablishmentService gRPC client.
type Client struct {
	grpc services.KeyEstablishmentServiceClient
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
	return &Client{grpc: services.NewKeyEstablishmentServiceClient(conn)}
}

func (c *Client) WrapKey(ctx context.Context, req *WrapKeyRequest) (*messages.WrapKeyResponse, error) {
	return c.grpc.WrapKey(ctx, req.build())
}

func (c *Client) UnwrapKey(ctx context.Context, req *UnwrapKeyRequest) (*messages.UnwrapKeyResponse, error) {
	return c.grpc.UnwrapKey(ctx, req.build())
}

func (c *Client) DeriveKey(ctx context.Context, req *DeriveKeyRequest) (*messages.DeriveKeyResponse, error) {
	return c.grpc.DeriveKey(ctx, req.build())
}

func (c *Client) KeyAgreement(ctx context.Context, req *KeyAgreementRequest) (*messages.KeyAgreementResponse, error) {
	return c.grpc.KeyAgreement(ctx, req.build())
}

func (c *Client) EncapsulateKey(ctx context.Context, req *EncapsulateKeyRequest) (*messages.EncapsulateKeyResponse, error) {
	return c.grpc.EncapsulateKey(ctx, req.build())
}

func (c *Client) DecapsulateKey(ctx context.Context, req *DecapsulateKeyRequest) (*messages.DecapsulateKeyResponse, error) {
	return c.grpc.DecapsulateKey(ctx, req.build())
}
