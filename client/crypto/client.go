package crypto

import (
	"context"
	"time"

	"github.ibm.com/citius/go-sdk/client/auth"
	"github.ibm.com/citius/go-sdk/client/config"
	"github.ibm.com/citius/go-sdk/client/internal/dial"
	"github.ibm.com/citius/go-sdk/client/internal/errors"
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"google.golang.org/grpc"
)

// Client wraps the CryptoService gRPC client.
type Client struct {
	grpc       services.CryptoServiceClient
	reqTimeout time.Duration
}

// NewClientFromConfigFile constructs a Client from a config file path.
// The config file is expected to be in YAML format and contain the necessary
// configuration for the crypto service.
// The file path is taken as is and is not modified (e.g. no base path is added).
func NewClientFromConfigFile(ctx context.Context, path string) (*Client, error) {
	const op = "crypto.NewClientFromConfigFile"
	cfg, tokenProvider, err := config.ResolveFromConfigFile(ctx, path, config.ServiceCrypto)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	client, err := NewClientFromConfig(ctx, cfg, tokenProvider)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return client, nil
}

// NewClientFromConfig constructs a Client from a resolved service config.
func NewClientFromConfig(ctx context.Context, cfg *config.ServiceConfig, tokenProvider auth.TokenProvider) (*Client, error) {
	const op = "crypto.NewClientFromConfig"
	conn, err := dial.Connect(cfg, tokenProvider)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	if cfg.Timeout != "" {
		reqTimeout, err := time.ParseDuration(cfg.Timeout)
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		return newClient(conn, withTimeout(reqTimeout)), nil
	}
	return newClient(conn), nil
}

// newClient constructs a Client from an existing gRPC connection.
func newClient(conn grpc.ClientConnInterface, opts ...Option) *Client {
	opt := getOpts(opts...)
	return &Client{grpc: services.NewCryptoServiceClient(conn), reqTimeout: opt.withTimeout}
}

func execWithTimeout[T any](ctx context.Context, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	ctx0 := ctx
	if timeout != 0 {
		ctxTimeout, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ctx0 = ctxTimeout
	}
	res, err := fn(ctx0)
	return res, err
}

func (c *Client) Encrypt(ctx context.Context, req *EncryptRequest) (*EncryptResponse, error) {
	fn := func(ctx context.Context) (*messages.EncryptResponse, error) {
		return c.grpc.Encrypt(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newEncryptResponse(resp), nil
}

func (c *Client) Decrypt(ctx context.Context, req *DecryptRequest) (*DecryptResponse, error) {
	fn := func(ctx context.Context) (*messages.DecryptResponse, error) {
		return c.grpc.Decrypt(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newDecryptResponse(resp), nil
}

func (c *Client) Sign(ctx context.Context, req *SignRequest) (*SignResponse, error) {
	fn := func(ctx context.Context) (*messages.SignResponse, error) {
		return c.grpc.Sign(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newSignResponse(resp), nil
}

func (c *Client) Verify(ctx context.Context, req *VerifyRequest) (*VerifyResponse, error) {
	fn := func(ctx context.Context) (*messages.VerifyResponse, error) {
		return c.grpc.Verify(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newVerifyResponse(resp), nil
}

func (c *Client) DigestSign(ctx context.Context, req *DigestSignRequest) (*DigestSignResponse, error) {
	fn := func(ctx context.Context) (*messages.DigestSignResponse, error) {
		return c.grpc.DigestSign(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newDigestSignResponse(resp), nil
}

func (c *Client) DigestVerify(ctx context.Context, req *DigestVerifyRequest) (*DigestVerifyResponse, error) {
	fn := func(ctx context.Context) (*messages.DigestVerifyResponse, error) {
		return c.grpc.DigestVerify(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newDigestVerifyResponse(resp), nil
}

func (c *Client) GenerateMAC(ctx context.Context, req *GenerateMACRequest) (*GenerateMACResponse, error) {
	fn := func(ctx context.Context) (*messages.GenerateMACResponse, error) {
		return c.grpc.GenerateMAC(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newGenerateMACResponse(resp), nil
}

func (c *Client) VerifyMAC(ctx context.Context, req *VerifyMACRequest) (*VerifyMACResponse, error) {
	fn := func(ctx context.Context) (*messages.VerifyMACResponse, error) {
		return c.grpc.VerifyMAC(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newVerifyMACResponse(resp), nil
}

func (c *Client) Digest(ctx context.Context, req *DigestRequest) (*DigestResponse, error) {
	fn := func(ctx context.Context) (*messages.DigestResponse, error) {
		return c.grpc.Digest(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newDigestResponse(resp), nil
}

func (c *Client) Xof(ctx context.Context, req *XofRequest) (*XofResponse, error) {
	fn := func(ctx context.Context) (*messages.XofResponse, error) {
		return c.grpc.Xof(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newXofResponse(resp), nil
}

func (c *Client) GenerateRandom(ctx context.Context, req *GenerateRandomRequest) (*GenerateRandomResponse, error) {
	fn := func(ctx context.Context) (*messages.GenerateRandomResponse, error) {
		return c.grpc.GenerateRandom(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newGenerateRandomResponse(resp), nil
}

func (c *Client) SeedRandom(ctx context.Context, req *SeedRandomRequest) (*SeedRandomResponse, error) {
	fn := func(ctx context.Context) (*messages.SeedRandomResponse, error) {
		return c.grpc.SeedRandom(ctx, req.build())
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, fn)
	if err != nil {
		return nil, err
	}
	return newSeedRandomResponse(resp), nil
}
