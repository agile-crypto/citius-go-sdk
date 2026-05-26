package common

import "github.ibm.com/citius/go-sdk/gen/go/types"

type SecurityProperties struct {
	SecurityStrength uint32
	SecurityLevel    types.NistSecurityLevel
	QuantumSafe      bool
	NistStatus       types.NistStatus
	FipsApproved     bool
}

func (s *SecurityProperties) ToProto() *types.UniversalSecurityProperties {
	if s == nil {
		return nil
	}
	return &types.UniversalSecurityProperties{
		SecurityStrengthBits: s.SecurityStrength,
		NistSecurityLevel:    s.SecurityLevel,
		QuantumSafe:          &s.QuantumSafe,
		NistStatus:           s.NistStatus,
		FipsApproved:         &s.FipsApproved,
	}
}
