package provider

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/api/services"
	"google.golang.org/grpc"
)

// Client wraps the ProviderService gRPC client.
type Client struct {
	grpc services.ProviderServiceClient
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
	return &Client{grpc: services.NewProviderServiceClient(conn)}
}

func (c *Client) ListProviders(ctx context.Context, req *ListProvidersRequest) (*services.ListProvidersResponse, error) {
	return c.grpc.ListProviders(ctx, req.build())
}

func (c *Client) GetProvider(ctx context.Context, req *GetProviderRequest) (*services.GetProviderResponse, error) {
	return c.grpc.GetProvider(ctx, req.build())
}

func (c *Client) RegisterProviderInstance(ctx context.Context, req *RegisterProviderInstanceRequest) (*services.RegisterProviderInstanceResponse, error) {
	return c.grpc.RegisterProviderInstance(ctx, req.build())
}

func (c *Client) ListProviderInstances(ctx context.Context, req *ListProviderInstancesRequest) (*services.ListProviderInstancesResponse, error) {
	return c.grpc.ListProviderInstances(ctx, req.build())
}

func (c *Client) GetProviderInstance(ctx context.Context, req *GetProviderInstanceRequest) (*services.GetProviderInstanceResponse, error) {
	return c.grpc.GetProviderInstance(ctx, req.build())
}

func (c *Client) UpdateProviderInstance(ctx context.Context, req *UpdateProviderInstanceRequest) (*services.UpdateProviderInstanceResponse, error) {
	return c.grpc.UpdateProviderInstance(ctx, req.build())
}

func (c *Client) DeleteProviderInstance(ctx context.Context, req *DeleteProviderInstanceRequest) (*services.DeleteProviderInstanceResponse, error) {
	return c.grpc.DeleteProviderInstance(ctx, req.build())
}

func (c *Client) MatchProviders(ctx context.Context, req *MatchProvidersRequest) (*services.MatchProvidersResponse, error) {
	return c.grpc.MatchProviders(ctx, req.build())
}
