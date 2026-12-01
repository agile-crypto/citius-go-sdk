package keymanagement

import (
	"context"
	"time"

	"github.com/agile-crypto/citius-api-go/gen/go/messages"
	"github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-go-sdk/client/config"
	"github.com/agile-crypto/citius-go-sdk/client/internal/dial"
	"github.com/agile-crypto/citius-go-sdk/client/internal/errors"
	"google.golang.org/grpc"
)

// Client wraps the KeyManagementService gRPC client.
// If timeout is 0, then no per-call timeout is applied on top of
// provided contexts.
type Client struct {
	grpc       services.KeyManagementServiceClient
	reqTimeout time.Duration
}

// NewClientFromConfigFile constructs a Client from a config file path.
// The config file is expected to be in YAML format and contain the necessary
// configuration for the key management service.
// The file path is taken as is and is not modified (e.g. no base path is added).
func NewClientFromConfigFile(ctx context.Context, path string) (*Client, error) {
	const op = "keymanagement.NewClientFromConfigFile"
	cfg, err := config.ResolveConfigFromFile(ctx, path, config.ServiceKeyManagement)
	if err != nil {
		return nil, errors.Wrap(op, err)
	}
	client, err := NewClientFromConfig(ctx, cfg)
	if err != nil {
		return nil, errors.Wrap(op, err)
	}
	return client, nil
}

// NewClientFromConfig constructs a Client from a resolved service config.
func NewClientFromConfig(ctx context.Context, cfg *config.ServiceConfig) (*Client, error) {
	const op = "keymanagement.NewClientFromConfig"
	conn, err := dial.Connect(cfg)
	if err != nil {
		return nil, errors.Wrap("keymanagement.NewClientFromConfig", err)
	}
	if cfg.Timeout != "" {
		reqTimeout, err := time.ParseDuration(cfg.Timeout)
		if err != nil {
			return nil, errors.Wrap(op, err)
		}
		return newClient(conn, withTimeout(reqTimeout)), nil
	}
	return newClient(conn), nil
}

// newClient constructs a Client from an existing gRPC connection.
// Available options:
//   - withTimeout: sets a timeout for individual API calls made by the client. If not set,
//     or set to 0, no timeout is applied on top of provided contexts.
func newClient(conn grpc.ClientConnInterface, opts ...Option) *Client {
	opt := getOpts(opts...)
	return &Client{grpc: services.NewKeyManagementServiceClient(conn), reqTimeout: opt.withTimeout}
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

func (c *Client) CreateKey(ctx context.Context, req *CreateKeyRequest) (*CreateKeyResponse, error) {
	const op = "keymanagement.(Client).CreateKey"
	req0, err := req.build()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("invalid create key request"))
	}
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.CreateKeyResponse, error) {
		return c.grpc.CreateKey(ctx, req0)
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to create key"))
	}
	return createKeyResponseFromProto(r)
}

func (c *Client) ReadKey(ctx context.Context, req *ReadKeyRequest) (*ReadKeyResponse, error) {
	const op = "keymanagement.(Client).ReadKey"
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ReadKeyResponse, error) {
		return c.grpc.ReadKey(ctx, req.build())
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to read key"))
	}
	return readKeyResponseFromProto(r)
}

func (c *Client) ListKeys(ctx context.Context, req *ListKeysRequest) (*ListKeysResponse, error) {
	const op = "keymanagement.(Client).ListKeys"
	req0, err := req.build()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("invalid list keys request"))
	}
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ListKeysResponse, error) {
		return c.grpc.ListKeys(ctx, req0)
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to list keys"))
	}
	return listKeysResponseFromProto(r)
}

func (c *Client) DeleteKey(ctx context.Context, req *DeleteKeyRequest) (*DeleteKeyResponse, error) {
	const op = "keymanagement.(Client).DeleteKey"
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.DeleteKeyResponse, error) {
		return c.grpc.DeleteKey(ctx, req.build())
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to delete key"))
	}
	return deleteKeyResponseFromProto(r), nil
}

func (c *Client) RotateKey(ctx context.Context, req *RotateKeyRequest) (*RotateKeyResponse, error) {
	const op = "keymanagement.(Client).RotateKey"
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.RotateKeyResponse, error) {
		return c.grpc.RotateKey(ctx, req.build())
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to rotate key"))
	}
	return rotateKeyResponseFromProto(r)
}

func (c *Client) TransformKey(ctx context.Context, req *TransformKeyRequest) (*TransformKeyResponse, error) {
	const op = "keymanagement.(Client).TransformKey"
	req0, err := req.build()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("invalid transform key request"))
	}
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.TransformKeyResponse, error) {
		return c.grpc.TransformKey(ctx, req0)
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to transform key"))
	}
	return transformKeyResponseFromProto(r)
}

func (c *Client) UpdateKeyPolicy(ctx context.Context, req *UpdateKeyPolicyRequest) (*UpdateKeyPolicyResponse, error) {
	const op = "keymanagement.(Client).UpdateKeyPolicy"
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.UpdateKeyPolicyResponse, error) {
		return c.grpc.UpdateKeyPolicy(ctx, req.build())
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to update key policy"))
	}
	return updateKeyPolicyResponseFromProto(r)
}

func (c *Client) MigrateKey(ctx context.Context, req *MigrateKeyRequest) (*MigrateKeyResponse, error) {
	const op = "keymanagement.(Client).MigrateKey"
	req0, err := req.build()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("invalid migrate key request"))
	}
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.MigrateKeyResponse, error) {
		return c.grpc.MigrateKey(ctx, req0)
	})
	if err != nil {
		return nil, err
	}
	return migrateKeyResponseFromProto(r)
}

func (c *Client) ValidateKeyOperation(ctx context.Context, req *ValidateKeyOperationRequest) (*ValidateKeyOperationResponse, error) {
	const op = "keymanagement.(Client).ValidateKeyOperation"
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ValidateKeyOperationResponse, error) {
		return c.grpc.ValidateKeyOperation(ctx, req.build())
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to validate key operation"))
	}
	return validateKeyOperationResponseFromProto(r)
}

func (c *Client) ExportKey(ctx context.Context, req *ExportKeyRequest) (*ExportKeyResponse, error) {
	const op = "keymanagement.(Client).ExportKey"
	req0, err := req.build()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("invalid export key request"))
	}
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ExportKeyResponse, error) {
		return c.grpc.ExportKey(ctx, req0)
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to export key"))
	}
	return exportKeyResponseFromProto(r)
}

func (c *Client) ImportKey(ctx context.Context, req *ImportKeyRequest) (*ImportKeyResponse, error) {
	const op = "keymanagement.(Client).ImportKey"
	req0, err := req.build()
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("invalid import key request"))
	}
	r, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ImportKeyResponse, error) {
		return c.grpc.ImportKey(ctx, req0)
	})
	if err != nil {
		return nil, errors.Wrap(op, err, errors.WithMessage("failed to import key"))
	}
	return importKeyResponseFromProto(r)
}
