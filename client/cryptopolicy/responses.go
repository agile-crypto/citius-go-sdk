package cryptopolicy

import (
	"fmt"

	"github.com/agile-crypto/citius-api-go/gen/go/messages"
)

type ListPoliciesResponse struct {
	PolicyNames   []string
	NextPageToken string
}

func listPoliciesResponseFromProto(proto *messages.ListCryptoPoliciesResponse) (*ListPoliciesResponse, error) {
	if proto == nil {
		return nil, fmt.Errorf("proto is nil")
	}
	lpr := &ListPoliciesResponse{
		PolicyNames:   make([]string, 0, len(proto.Policies)),
		NextPageToken: proto.NextPageToken,
	}
	for _, policySummary := range proto.Policies {
		if policySummary != nil {
			lpr.PolicyNames = append(lpr.PolicyNames, policySummary.Name)
		}
	}
	return lpr, nil

}

type EvaluatePolicyResponse struct {
	Allowed bool
	Reason  string
}

func evaluatePolicyResponseFromProto(proto *messages.EvaluatePolicyResponse) (*EvaluatePolicyResponse, error) {
	if proto == nil {
		return nil, fmt.Errorf("proto is nil")
	}
	return &EvaluatePolicyResponse{
		Allowed: proto.Allowed,
		Reason:  proto.Message,
	}, nil
}

type ReadPolicyResponse struct {
	PolicyName     string
	PolicyDocument string
}
