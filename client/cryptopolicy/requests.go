package cryptopolicy

import (
	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

// ── CreateCryptoPolicy ────────────────────────────────────────────────────────

type CreateCryptoPolicyRequest struct {
	inner *messages.CreateCryptoPolicyRequest
}

func NewCreateCryptoPolicyRequest(name, policyDocument string) *CreateCryptoPolicyRequest {
	return &CreateCryptoPolicyRequest{inner: &messages.CreateCryptoPolicyRequest{
		Name:           name,
		PolicyDocument: policyDocument,
	}}
}

func (r *CreateCryptoPolicyRequest) build() *messages.CreateCryptoPolicyRequest { return r.inner }

// ── ReadCryptoPolicy ──────────────────────────────────────────────────────────

type ReadCryptoPolicyRequest struct {
	inner *messages.ReadCryptoPolicyRequest
}

func NewReadCryptoPolicyRequest(name string) *ReadCryptoPolicyRequest {
	return &ReadCryptoPolicyRequest{inner: &messages.ReadCryptoPolicyRequest{Name: name}}
}

func (r *ReadCryptoPolicyRequest) build() *messages.ReadCryptoPolicyRequest { return r.inner }

// ── UpdateCryptoPolicy ────────────────────────────────────────────────────────

type UpdateCryptoPolicyRequest struct {
	inner *messages.UpdateCryptoPolicyRequest
}

func NewUpdateCryptoPolicyRequest(name, policyDocument string) *UpdateCryptoPolicyRequest {
	return &UpdateCryptoPolicyRequest{inner: &messages.UpdateCryptoPolicyRequest{
		Name:           name,
		PolicyDocument: policyDocument,
	}}
}

func (r *UpdateCryptoPolicyRequest) build() *messages.UpdateCryptoPolicyRequest { return r.inner }

// ── DeleteCryptoPolicy ────────────────────────────────────────────────────────

type DeleteCryptoPolicyRequest struct {
	inner *messages.DeleteCryptoPolicyRequest
}

func NewDeleteCryptoPolicyRequest(name string) *DeleteCryptoPolicyRequest {
	return &DeleteCryptoPolicyRequest{inner: &messages.DeleteCryptoPolicyRequest{Name: name}}
}

func (r *DeleteCryptoPolicyRequest) build() *messages.DeleteCryptoPolicyRequest { return r.inner }

// ── ListCryptoPolicies ────────────────────────────────────────────────────────

type ListCryptoPoliciesRequest struct {
	inner *messages.ListCryptoPoliciesRequest
}

func NewListCryptoPoliciesRequest() *ListCryptoPoliciesRequest {
	return &ListCryptoPoliciesRequest{inner: &messages.ListCryptoPoliciesRequest{}}
}

func (r *ListCryptoPoliciesRequest) WithNamePrefix(prefix string) *ListCryptoPoliciesRequest {
	r.inner.NamePrefix = prefix
	return r
}

func (r *ListCryptoPoliciesRequest) WithPageSize(size int32) *ListCryptoPoliciesRequest {
	r.inner.PageSize = size
	return r
}

func (r *ListCryptoPoliciesRequest) WithPageToken(token string) *ListCryptoPoliciesRequest {
	r.inner.PageToken = token
	return r
}

func (r *ListCryptoPoliciesRequest) build() *messages.ListCryptoPoliciesRequest { return r.inner }

// ── EvaluatePolicy ────────────────────────────────────────────────────────────

type EvaluatePolicyRequest struct {
	inner *messages.EvaluatePolicyRequest
}

func NewEvaluatePolicyRequest(policyName string, operation types.CryptoOperation) *EvaluatePolicyRequest {
	return &EvaluatePolicyRequest{inner: &messages.EvaluatePolicyRequest{
		PolicyName: policyName,
		Operation:  operation,
	}}
}

func (r *EvaluatePolicyRequest) WithKeyName(keyName string) *EvaluatePolicyRequest {
	r.inner.KeyName = keyName
	return r
}

func (r *EvaluatePolicyRequest) WithTemplateId(id string) *EvaluatePolicyRequest {
	r.inner.TemplateId = id
	return r
}

func (r *EvaluatePolicyRequest) WithScopeSpec(s *types.ScopeSpecification) *EvaluatePolicyRequest {
	r.inner.ScopeSpec = s
	return r
}

func (r *EvaluatePolicyRequest) WithProviderId(id string) *EvaluatePolicyRequest {
	r.inner.ProviderId = id
	return r
}

func (r *EvaluatePolicyRequest) WithProperties(props map[string]string) *EvaluatePolicyRequest {
	r.inner.Properties = props
	return r
}

func (r *EvaluatePolicyRequest) build() *messages.EvaluatePolicyRequest { return r.inner }

// ── BatchEvaluatePolicy ───────────────────────────────────────────────────────

type BatchEvaluatePolicyRequest struct {
	inner *messages.BatchEvaluatePolicyRequest
}

// NewBatchEvaluatePolicyRequest accepts the individual EvaluatePolicy requests
// already built by the caller.
func NewBatchEvaluatePolicyRequest(evaluations ...*EvaluatePolicyRequest) *BatchEvaluatePolicyRequest {
	inner := make([]*messages.EvaluatePolicyRequest, len(evaluations))
	for i, e := range evaluations {
		inner[i] = e.build()
	}
	return &BatchEvaluatePolicyRequest{inner: &messages.BatchEvaluatePolicyRequest{Evaluations: inner}}
}

func (r *BatchEvaluatePolicyRequest) build() *messages.BatchEvaluatePolicyRequest { return r.inner }
