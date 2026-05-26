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

func NewClientFromConfigFile(ctx context.Context, path string) (*Client, error) {
	const op = "crypto.NewClientFromConfigFile"
	cfg, err := config.Load(path)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	cryptoCfg := cfg.Resolve(cfg.Crypto)
	if cryptoCfg == nil {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "crypto service is not configured")
	}

	var tokenProvider auth.TokenProvider = nil
	if cryptoCfg.Auth.Enabled {
		if cryptoCfg.Auth.Token != "" {
			tokenProvider = auth.NewStaticToken(cryptoCfg.Auth.Token)
		} else {
			return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
				"auth is enabled but token is not provided; only static token provider are supported at this moment")
		}
	}

	client, err := NewClientFromConfig(ctx, cryptoCfg, tokenProvider)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return client, nil
}

// NewClientFromConfig constructs a Client from a resolved service config.
func NewClientFromConfig(ctx context.Context, cfg *config.Service, tokenProvider auth.TokenProvider) (*Client, error) {
	const op = "crypto.NewClientFromConfig"
	conn, err := dial.Connect(cfg, tokenProvider)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	var reqTimeout time.Duration = 0
	if cfg.Timeout != "" {
		reqTimeout, err = time.ParseDuration(cfg.Timeout)
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
	}
	return newClient(conn, reqTimeout), nil
}

// newClient constructs a Client from an existing gRPC connection.
func newClient(conn grpc.ClientConnInterface, timeout time.Duration) *Client {
	return &Client{grpc: services.NewCryptoServiceClient(conn), reqTimeout: timeout}
}

func (c *Client) Encrypt(ctx context.Context, req *EncryptRequest) (*EncryptResponse, error) {
	var (
		resp *messages.EncryptResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.Encrypt(ctx0, req.build())
	} else {
		resp, err = c.grpc.Encrypt(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newEncryptResponse(resp), nil
}

func (c *Client) Decrypt(ctx context.Context, req *DecryptRequest) (*DecryptResponse, error) {
	var (
		resp *messages.DecryptResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.Decrypt(ctx0, req.build())
	} else {
		resp, err = c.grpc.Decrypt(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newDecryptResponse(resp), nil
}

func (c *Client) Sign(ctx context.Context, req *SignRequest) (*SignResponse, error) {
	var (
		resp *messages.SignResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.Sign(ctx0, req.build())
	} else {
		resp, err = c.grpc.Sign(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newSignResponse(resp), nil
}

func (c *Client) Verify(ctx context.Context, req *VerifyRequest) (*VerifyResponse, error) {
	var (
		resp *messages.VerifyResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.Verify(ctx0, req.build())
	} else {
		resp, err = c.grpc.Verify(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newVerifyResponse(resp), nil
}

func (c *Client) DigestSign(ctx context.Context, req *DigestSignRequest) (*DigestSignResponse, error) {
	var resp *messages.DigestSignResponse
	var err error
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.DigestSign(ctx0, req.build())
	} else {
		resp, err = c.grpc.DigestSign(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newDigestSignResponse(resp), nil
}

func (c *Client) DigestVerify(ctx context.Context, req *DigestVerifyRequest) (*DigestVerifyResponse, error) {
	var resp *messages.DigestVerifyResponse
	var err error
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.DigestVerify(ctx0, req.build())
	} else {
		resp, err = c.grpc.DigestVerify(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newDigestVerifyResponse(resp), nil
}

func (c *Client) GenerateMAC(ctx context.Context, req *GenerateMACRequest) (*GenerateMACResponse, error) {
	var (
		resp *messages.GenerateMACResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.GenerateMAC(ctx0, req.build())
	} else {
		resp, err = c.grpc.GenerateMAC(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newGenerateMACResponse(resp), nil
}

func (c *Client) VerifyMAC(ctx context.Context, req *VerifyMACRequest) (*VerifyMACResponse, error) {
	var (
		resp *messages.VerifyMACResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.VerifyMAC(ctx0, req.build())
	} else {
		resp, err = c.grpc.VerifyMAC(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newVerifyMACResponse(resp), nil
}

func (c *Client) Digest(ctx context.Context, req *DigestRequest) (*DigestResponse, error) {
	var (
		resp *messages.DigestResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.Digest(ctx0, req.build())
	} else {
		resp, err = c.grpc.Digest(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newDigestResponse(resp), nil
}

func (c *Client) Xof(ctx context.Context, req *XofRequest) (*XofResponse, error) {
	var (
		resp *messages.XofResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.Xof(ctx0, req.build())
	} else {
		resp, err = c.grpc.Xof(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newXofResponse(resp), nil
}

func (c *Client) GenerateRandom(ctx context.Context, req *GenerateRandomRequest) (*GenerateRandomResponse, error) {
	var (
		resp *messages.GenerateRandomResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.GenerateRandom(ctx0, req.build())
	} else {
		resp, err = c.grpc.GenerateRandom(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newGenerateRandomResponse(resp), nil
}

func (c *Client) SeedRandom(ctx context.Context, req *SeedRandomRequest) (*SeedRandomResponse, error) {
	var (
		resp *messages.SeedRandomResponse
		err  error
	)
	if c.reqTimeout != 0 {
		ctx0, cancel := context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		resp, err = c.grpc.SeedRandom(ctx0, req.build())
	} else {
		resp, err = c.grpc.SeedRandom(ctx, req.build())
	}
	if err != nil {
		return nil, err
	}
	return newSeedRandomResponse(resp), nil
}
