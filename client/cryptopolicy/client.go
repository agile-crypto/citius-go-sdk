package cryptopolicy

import (
	"context"
	"fmt"
	"time"

	"github.com/agile-crypto/citius-api-go/gen/go/messages"
	"github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-go-sdk/client/config"
	"github.com/agile-crypto/citius-go-sdk/client/internal/dial"
	"github.com/agile-crypto/citius-go-sdk/client/internal/errors"
	"google.golang.org/grpc"
)

// Client wraps the CryptoPolicyService gRPC client.
type Client struct {
	grpc       services.CryptoPolicyServiceClient
	reqTimeout time.Duration
}

// NewClientFromConfigFile constructs a Client from a config file path.
// The config file is expected to be in YAML format and contain the necessary
// configuration for the crypto policy service.
// The file path is taken as is and is not modified (e.g. no base path is added).
func NewClientFromConfigFile(ctx context.Context, path string) (*Client, error) {
	const op = "cryptopolicy.NewClientFromConfigFile"
	cfg, err := config.ResolveConfigFromFile(ctx, path, config.ServiceCrypto)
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
	const op = "cryptopolicy.NewClientFromConfig"
	conn, err := dial.Connect(cfg)
	if err != nil {
		return nil, errors.Wrap(op, err)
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
func newClient(conn grpc.ClientConnInterface, opts ...Option) *Client {
	options := getOpts(opts...)
	return &Client{grpc: services.NewCryptoPolicyServiceClient(conn), reqTimeout: options.withTimeout}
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

// Creates a new cryptographic policy with the given name and policy document as content.
// The policy document is expected to be a string representation of the policy, following the format defined by the service.
// Returns a boolean indicating success, a message from the service in case of failure, and an error if the operation fails.
func (c *Client) CreatePolicy(ctx context.Context, policyName string, policyDocument string) (bool, string, error) {
	if policyName == "" {
		return false, "", fmt.Errorf("invalid request: policy name must be set")
	}
	if policyDocument == "" {
		return false, "", fmt.Errorf("invalid request: policy document must be set")
	}
	req := &messages.CreateCryptoPolicyRequest{
		Name:           policyName,
		PolicyDocument: policyDocument,
	}
	resp, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.CreateCryptoPolicyResponse, error) {
		return c.grpc.CreateCryptoPolicy(ctx, req)
	})
	if err != nil {
		return false, "", fmt.Errorf("failed to create policy: %w", err)
	}
	return resp.Success, resp.Message, nil
}

// Reads a cryptographic policy with the given name. Returns the policy name and document if found,
// and an error if the operation fails or the policy is not found.
func (c *Client) ReadPolicy(ctx context.Context, policyName string) (*ReadPolicyResponse, error) {
	if policyName == "" {
		return nil, fmt.Errorf("invalid request: policy name must be set")
	}
	req := &messages.ReadCryptoPolicyRequest{
		Name: policyName,
	}
	res, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ReadCryptoPolicyResponse, error) {
		return c.grpc.ReadCryptoPolicy(ctx, req)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read policy: %w", err)
	}
	return &ReadPolicyResponse{
		PolicyName:     res.Name,
		PolicyDocument: res.PolicyDocument,
	}, nil
}

// Updates an existing cryptographic policy with the given name and new policy document.
// Returns a boolean indicating success, a message from the service in case of failure, and an error if the operation fails.
func (c *Client) UpdatePolicy(ctx context.Context, policyName string, policyDocument string) (bool, string, error) {
	if policyName == "" {
		return false, "", fmt.Errorf("invalid request: policy name must be set")
	}
	if policyDocument == "" {
		return false, "", fmt.Errorf("invalid request: policy document cannot be empty")
	}
	req := &messages.UpdateCryptoPolicyRequest{
		Name:           policyName,
		PolicyDocument: policyDocument,
	}
	res, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.UpdateCryptoPolicyResponse, error) {
		return c.grpc.UpdateCryptoPolicy(ctx, req)
	})
	if err != nil {
		return false, "", fmt.Errorf("failed to update policy: %w", err)
	}
	return res.Success, res.Message, nil
}

// Deletes a cryptographic policy with the given name. Returns a boolean indicating whether
// the deletion was successful, and an error if the operation fails.
func (c *Client) DeletePolicy(ctx context.Context, policyName string) (bool, error) {
	if policyName == "" {
		return false, fmt.Errorf("invalid request: policy name must be set")
	}
	req := &messages.DeleteCryptoPolicyRequest{
		Name: policyName,
	}
	res, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.DeleteCryptoPolicyResponse, error) {
		return c.grpc.DeleteCryptoPolicy(ctx, req)
	})
	if err != nil {
		return false, fmt.Errorf("failed to delete policy: %w", err)
	}
	return res.Success, nil
}

// List cryptographic policies, with optional filtering by name prefix and pagination support through page size and page token.
// Returns the list of policy names, matching the optional name prefix filter if provided, along with a next page token if
// there are more results to retrieve, and an error if the operation fails.
//
// Available options:
//   - WithNamePrefix(string): Filters the policies by the specified name prefix.
//   - WithPageSize(int32): Sets the maximum number of policies to return in a single response.
//   - WithPageToken(string): Specifies the token for retrieving the results (next page of a previous result).
func (c *Client) ListPolicies(ctx context.Context, opts ...Option) (*ListPoliciesResponse, error) {
	opt := getOpts(opts...)
	req := &messages.ListCryptoPoliciesRequest{
		NamePrefix: opt.withNamePrefix,
		PageSize:   opt.withPageSize,
		PageToken:  opt.withPageToken,
	}
	res0, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.ListCryptoPoliciesResponse, error) {
		return c.grpc.ListCryptoPolicies(ctx, req)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list policies: %w", err)
	}
	res, err := listPoliciesResponseFromProto(res0)
	if err != nil {
		return nil, fmt.Errorf("failed to parse list policies response: %w", err)
	}
	return res, nil
}

// Evaluates a triplet (operation, template, provider) against the given cryptographic policy.
// The request must be constructed with [NewEvaluatePolicyRequest].
// Returns the result of the evaluation, including whether the operation is allowed, the reason if it's not allowed, and an error if the operation fails.
func (c *Client) EvaluatePolicy(ctx context.Context, req *EvaluatePolicyRequest) (*EvaluatePolicyResponse, error) {
	req0, err := req.build()
	if err != nil {
		return nil, fmt.Errorf("failed to build evaluate policy request: %w", err)
	}
	res0, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.EvaluatePolicyResponse, error) {
		return c.grpc.EvaluatePolicy(ctx, req0)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to evaluate policy: %w", err)
	}
	res, err := evaluatePolicyResponseFromProto(res0)
	if err != nil {
		return nil, fmt.Errorf("failed to parse evaluate policy response: %w", err)
	}
	return res, nil
}

// Evaluates multiple triplets (operation, template, provider) against the given cryptographic policies in a single batch request.
// Each request in the batch must be constructed with [NewEvaluatePolicyRequest].
// Returns the list of evaluation results corresponding to each request as a map whose
// keys are policy names, and an error if the operation fails.
func (c *Client) BatchEvaluatePolicy(ctx context.Context, reqs []*EvaluatePolicyRequest) (map[string]*EvaluatePolicyResponse, error) {
	evaluationReqs := make([]*messages.EvaluatePolicyRequest, len(reqs))
	for i, req := range reqs {
		if req == nil {
			return nil, fmt.Errorf("request at index %d is nil", i)
		}
		protoReq, err := req.build()
		if err != nil {
			return nil, fmt.Errorf("failed to batch evaluate policy: %w", err)
		}
		evaluationReqs[i] = protoReq
	}
	req0 := &messages.BatchEvaluatePolicyRequest{
		Evaluations: evaluationReqs,
	}
	res0, err := execWithTimeout(ctx, c.reqTimeout, func(ctx context.Context) (*messages.BatchEvaluatePolicyResponse, error) {
		return c.grpc.BatchEvaluatePolicy(ctx, req0)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to batch evaluate policy: %w", err)
	}
	if len(res0.Results) != len(reqs) {
		return nil, fmt.Errorf("failed to batch evaluate policy: number of results %d does not match number of requests %d", len(res0.Results), len(reqs))
	}
	res := make(map[string]*EvaluatePolicyResponse, len(res0.Results))
	for i, protoEvalRes := range res0.Results {
		if protoEvalRes == nil {
			return nil, fmt.Errorf("evaluation result at index %d is nil", i)
		}
		policyName := reqs[i].policyName
		evalRes, err := evaluatePolicyResponseFromProto(protoEvalRes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse evaluation result for policy %s: %w", policyName, err)
		}
		res[policyName] = evalRes
	}
	return res, nil
}
