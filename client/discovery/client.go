package discovery

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/api/services"
	"google.golang.org/grpc"
)

// Client wraps the AlgorithmDiscoveryService gRPC client.
type Client struct {
	grpc services.AlgorithmDiscoveryServiceClient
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
	return &Client{grpc: services.NewAlgorithmDiscoveryServiceClient(conn)}
}

func (c *Client) ListTemplates(ctx context.Context, req *ListTemplatesRequest) (*services.ListTemplatesResponse, error) {
	return c.grpc.ListTemplates(ctx, req.build())
}

func (c *Client) GetTemplate(ctx context.Context, req *GetTemplateRequest) (*services.GetTemplateResponse, error) {
	return c.grpc.GetTemplate(ctx, req.build())
}

func (c *Client) ListScopes(ctx context.Context, req *ListScopesRequest) (*services.ListScopesResponse, error) {
	return c.grpc.ListScopes(ctx, req.build())
}
