package cryptopolicy

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"google.golang.org/grpc"
)

// Client wraps the CryptoPolicyService gRPC client.
type Client struct {
	grpc services.CryptoPolicyServiceClient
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
	return &Client{grpc: services.NewCryptoPolicyServiceClient(conn)}
}

func (c *Client) CreateCryptoPolicy(ctx context.Context, req *CreateCryptoPolicyRequest) (*messages.CreateCryptoPolicyResponse, error) {
	return c.grpc.CreateCryptoPolicy(ctx, req.build())
}

func (c *Client) ReadCryptoPolicy(ctx context.Context, req *ReadCryptoPolicyRequest) (*messages.ReadCryptoPolicyResponse, error) {
	return c.grpc.ReadCryptoPolicy(ctx, req.build())
}

func (c *Client) UpdateCryptoPolicy(ctx context.Context, req *UpdateCryptoPolicyRequest) (*messages.UpdateCryptoPolicyResponse, error) {
	return c.grpc.UpdateCryptoPolicy(ctx, req.build())
}

func (c *Client) DeleteCryptoPolicy(ctx context.Context, req *DeleteCryptoPolicyRequest) (*messages.DeleteCryptoPolicyResponse, error) {
	return c.grpc.DeleteCryptoPolicy(ctx, req.build())
}

func (c *Client) ListCryptoPolicies(ctx context.Context, req *ListCryptoPoliciesRequest) (*messages.ListCryptoPoliciesResponse, error) {
	return c.grpc.ListCryptoPolicies(ctx, req.build())
}

func (c *Client) EvaluatePolicy(ctx context.Context, req *EvaluatePolicyRequest) (*messages.EvaluatePolicyResponse, error) {
	return c.grpc.EvaluatePolicy(ctx, req.build())
}

func (c *Client) BatchEvaluatePolicy(ctx context.Context, req *BatchEvaluatePolicyRequest) (*messages.BatchEvaluatePolicyResponse, error) {
	return c.grpc.BatchEvaluatePolicy(ctx, req.build())
}
