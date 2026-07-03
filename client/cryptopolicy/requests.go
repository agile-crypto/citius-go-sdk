package cryptopolicy

import (
	"fmt"

	"github.ibm.com/citius/go-sdk/gen/go/api/messages"
	"github.ibm.com/citius/go-sdk/gen/go/api/types"
)

// ── EvaluatePolicy ────────────────────────────────────────────────────────────

type EvaluatePolicyRequest struct {
	policyName string
	operation  types.CryptoOperation
	keyName    string
	templateID string
	providerID string
}

// NewEvaluatePolicyRequest creates a new EvaluatePolicyRequest with the required parameters
// policyName, operation. Optional parameters can be set via the provided builder methods.
// One of the following set of optional parameters must be provided:
//   - the key name with [WithKeyName], in that case the operation is evaluated against the policy with the current version
//     of the specified key.
//   - the template ID and provider ID with [WithTemplateID] and [WithProviderID], in that case the (operation, template, provider) triplet
//     is evaluated against the policy.
//   - the scope specification with [WithScopeSpec], in that case the operation is evaluated against the policy with a hypothetical key
//
// No other options are available.
func NewEvaluatePolicyRequest(policyName string, operation types.CryptoOperation) *EvaluatePolicyRequest {
	return &EvaluatePolicyRequest{
		policyName: policyName,
		operation:  operation,
	}
}

// Sets the key name for this request, indicating that the policy should be evaluated against the current version key associated
// with the provided name.
func (r *EvaluatePolicyRequest) WithKeyName(keyName string) *EvaluatePolicyRequest {
	r.keyName = keyName
	return r
}

// Sets the template ID for this request, indicating that the policy should be evaluated against the provided
// template and the provider specified with [WithProviderID].
func (r *EvaluatePolicyRequest) WithTemplateID(id string) *EvaluatePolicyRequest {
	r.templateID = id
	return r
}

// Sets the provider ID for this request, indicating that the policy should be evaluated against the provided
// provider and the template specified with [WithTemplateID].
func (r *EvaluatePolicyRequest) WithProviderID(id string) *EvaluatePolicyRequest {
	r.providerID = id
	return r
}

func (r *EvaluatePolicyRequest) build() (*messages.EvaluatePolicyRequest, error) {
	if r.policyName == "" {
		return nil, fmt.Errorf("invalid request: policy name must be set")
	}
	if r.operation == types.CryptoOperation_CRYPTO_OPERATION_UNSPECIFIED {
		return nil, fmt.Errorf("invalid request: operation must be set")
	}
	if r.keyName == "" && (r.templateID == "" || r.providerID == "") {
		return nil, fmt.Errorf("invalid request: either key name or both template ID and provider ID must be set")
	}
	return &messages.EvaluatePolicyRequest{
		PolicyName: r.policyName,
		Operation:  r.operation,
		KeyName:    r.keyName,
		TemplateId: r.templateID,
		ProviderId: r.providerID,
	}, nil
}
