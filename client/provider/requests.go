package provider

import (
	"github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-api-go/gen/go/types"
)

// ── ListProviders ─────────────────────────────────────────────────────────────

type ListProvidersRequest struct {
	inner *services.ListProvidersRequest
}

func NewListProvidersRequest() *ListProvidersRequest {
	return &ListProvidersRequest{inner: &services.ListProvidersRequest{}}
}

func (r *ListProvidersRequest) WithTemplateID(id string) *ListProvidersRequest {
	r.inner.TemplateId = id
	return r
}

func (r *ListProvidersRequest) WithRequirements(req *types.ProviderRequirements) *ListProvidersRequest {
	r.inner.Requirements = req
	return r
}

func (r *ListProvidersRequest) WithPageSize(size int32) *ListProvidersRequest {
	r.inner.PageSize = size
	return r
}

func (r *ListProvidersRequest) WithPageToken(token string) *ListProvidersRequest {
	r.inner.PageToken = token
	return r
}

func (r *ListProvidersRequest) build() *services.ListProvidersRequest { return r.inner }

// ── GetProvider ───────────────────────────────────────────────────────────────

type GetProviderRequest struct {
	inner *services.GetProviderRequest
}

func NewGetProviderRequest(providerID string) *GetProviderRequest {
	return &GetProviderRequest{inner: &services.GetProviderRequest{ProviderId: providerID}}
}

func (r *GetProviderRequest) build() *services.GetProviderRequest { return r.inner }

// ── RegisterProviderInstance ──────────────────────────────────────────────────

type RegisterProviderInstanceRequest struct {
	inner *services.RegisterProviderInstanceRequest
}

func NewRegisterProviderInstanceRequest(instance *types.ProviderInstance) *RegisterProviderInstanceRequest {
	return &RegisterProviderInstanceRequest{inner: &services.RegisterProviderInstanceRequest{Instance: instance}}
}

func (r *RegisterProviderInstanceRequest) build() *services.RegisterProviderInstanceRequest {
	return r.inner
}

// ── ListProviderInstances ─────────────────────────────────────────────────────

type ListProviderInstancesRequest struct {
	inner *services.ListProviderInstancesRequest
}

func NewListProviderInstancesRequest() *ListProviderInstancesRequest {
	return &ListProviderInstancesRequest{inner: &services.ListProviderInstancesRequest{}}
}

func (r *ListProviderInstancesRequest) WithProviderID(id string) *ListProviderInstancesRequest {
	r.inner.ProviderId = id
	return r
}

func (r *ListProviderInstancesRequest) WithRequirements(req *types.ProviderRequirements) *ListProviderInstancesRequest {
	r.inner.Requirements = req
	return r
}

func (r *ListProviderInstancesRequest) WithEnabledOnly(enabled bool) *ListProviderInstancesRequest {
	r.inner.EnabledOnly = enabled
	return r
}

func (r *ListProviderInstancesRequest) build() *services.ListProviderInstancesRequest { return r.inner }

// ── GetProviderInstance ───────────────────────────────────────────────────────

type GetProviderInstanceRequest struct {
	inner *services.GetProviderInstanceRequest
}

func NewGetProviderInstanceRequest(instanceID string) *GetProviderInstanceRequest {
	return &GetProviderInstanceRequest{inner: &services.GetProviderInstanceRequest{InstanceId: instanceID}}
}

func (r *GetProviderInstanceRequest) build() *services.GetProviderInstanceRequest { return r.inner }

// ── UpdateProviderInstance ────────────────────────────────────────────────────

type UpdateProviderInstanceRequest struct {
	inner *services.UpdateProviderInstanceRequest
}

func NewUpdateProviderInstanceRequest(instance *types.ProviderInstance) *UpdateProviderInstanceRequest {
	return &UpdateProviderInstanceRequest{inner: &services.UpdateProviderInstanceRequest{Instance: instance}}
}

func (r *UpdateProviderInstanceRequest) build() *services.UpdateProviderInstanceRequest {
	return r.inner
}

// ── DeleteProviderInstance ────────────────────────────────────────────────────

type DeleteProviderInstanceRequest struct {
	inner *services.DeleteProviderInstanceRequest
}

func NewDeleteProviderInstanceRequest(instanceID string) *DeleteProviderInstanceRequest {
	return &DeleteProviderInstanceRequest{inner: &services.DeleteProviderInstanceRequest{InstanceId: instanceID}}
}

func (r *DeleteProviderInstanceRequest) build() *services.DeleteProviderInstanceRequest {
	return r.inner
}

// ── MatchProviders ────────────────────────────────────────────────────────────

type MatchProvidersRequest struct {
	inner *services.MatchProvidersRequest
}

func NewMatchProvidersRequest(templateID string) *MatchProvidersRequest {
	return &MatchProvidersRequest{inner: &services.MatchProvidersRequest{TemplateId: templateID}}
}

func (r *MatchProvidersRequest) WithRequirements(req *types.ProviderRequirements) *MatchProvidersRequest {
	r.inner.Requirements = req
	return r
}

func (r *MatchProvidersRequest) build() *services.MatchProvidersRequest { return r.inner }
