package crypto

import (
	"context"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"google.golang.org/grpc"
)

// Client wraps the CryptoService gRPC client.
type Client struct {
	grpc services.CryptoServiceClient
}

// NewClientFromConfig constructs a Client from a resolved service config.
func NewClientFromConfig(cfg *config.Service, tokenProvider auth.TokenProvider) (*Client, error) {
	conn, err := dial.Connect(cfg, tokenProvider)
	if err != nil {
		return nil, err
	}
	return NewClient(conn), nil
}

// NewClient constructs a Client from an existing gRPC connection.
func NewClient(conn grpc.ClientConnInterface) *Client {
	return &Client{grpc: services.NewCryptoServiceClient(conn)}
}

func (c *Client) Encrypt(ctx context.Context, req *EncryptRequest) (*messages.EncryptResponse, error) {
	return c.grpc.Encrypt(ctx, req.build())
}

func (c *Client) Decrypt(ctx context.Context, req *DecryptRequest) (*messages.DecryptResponse, error) {
	return c.grpc.Decrypt(ctx, req.build())
}

func (c *Client) Sign(ctx context.Context, req *SignRequest) (*messages.SignResponse, error) {
	return c.grpc.Sign(ctx, req.build())
}

func (c *Client) Verify(ctx context.Context, req *VerifyRequest) (*messages.VerifyResponse, error) {
	return c.grpc.Verify(ctx, req.build())
}

func (c *Client) DigestSign(ctx context.Context, req *DigestSignRequest) (*messages.DigestSignResponse, error) {
	return c.grpc.DigestSign(ctx, req.build())
}

func (c *Client) DigestVerify(ctx context.Context, req *DigestVerifyRequest) (*messages.DigestVerifyResponse, error) {
	return c.grpc.DigestVerify(ctx, req.build())
}

func (c *Client) GenerateMAC(ctx context.Context, req *GenerateMACRequest) (*messages.GenerateMACResponse, error) {
	return c.grpc.GenerateMAC(ctx, req.build())
}

func (c *Client) VerifyMAC(ctx context.Context, req *VerifyMACRequest) (*messages.VerifyMACResponse, error) {
	return c.grpc.VerifyMAC(ctx, req.build())
}

func (c *Client) Digest(ctx context.Context, req *DigestRequest) (*messages.DigestResponse, error) {
	return c.grpc.Digest(ctx, req.build())
}

func (c *Client) Xof(ctx context.Context, req *XofRequest) (*messages.XofResponse, error) {
	return c.grpc.Xof(ctx, req.build())
}

func (c *Client) GenerateRandom(ctx context.Context, req *GenerateRandomRequest) (*messages.GenerateRandomResponse, error) {
	return c.grpc.GenerateRandom(ctx, req.build())
}

func (c *Client) SeedRandom(ctx context.Context, req *SeedRandomRequest) (*messages.SeedRandomResponse, error) {
	return c.grpc.SeedRandom(ctx, req.build())
}
