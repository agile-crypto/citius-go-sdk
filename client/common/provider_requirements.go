package common

import "github.com/agile-crypto/citius-api-go/gen/go/types"

type ProviderRequirements struct {
	Fips140Certified          bool
	MinFipsLevel              types.Fips140Level
	CommonCriteriaCertified   bool
	FormallyVerified          bool
	ConstantTime              bool
	SideChannelHardened       bool
	NoKnownCVEs               bool
	PreferHardwareAccelerated bool
	AdditionalProperties      map[string]string
}

func (p *ProviderRequirements) ToProto() *types.ProviderRequirements {
	if p == nil {
		return nil
	}
	return &types.ProviderRequirements{
		Fips_140Certified:         &p.Fips140Certified,
		MinFipsLevel:              p.MinFipsLevel,
		CommonCriteriaCertified:   &p.CommonCriteriaCertified,
		FormallyVerified:          &p.FormallyVerified,
		ConstantTime:              &p.ConstantTime,
		SideChannelHardened:       &p.SideChannelHardened,
		NoKnownCve:                &p.NoKnownCVEs,
		PreferHardwareAccelerated: &p.PreferHardwareAccelerated,
		Additional:                p.AdditionalProperties,
	}
}
