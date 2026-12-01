package discovery

import (
	"github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-api-go/gen/go/types"
)

// ── ListTemplates ─────────────────────────────────────────────────────────────

type ListTemplatesRequest struct {
	inner *services.ListTemplatesRequest
}

func NewListTemplatesRequest() *ListTemplatesRequest {
	return &ListTemplatesRequest{inner: &services.ListTemplatesRequest{}}
}

func (r *ListTemplatesRequest) WithScopeSpec(s *types.ScopeSpecification) *ListTemplatesRequest {
	r.inner.ScopeSpec = s
	return r
}

func (r *ListTemplatesRequest) WithAllowedStatuses(statuses []types.TemplateStatus) *ListTemplatesRequest {
	r.inner.AllowedStatuses = statuses
	return r
}

func (r *ListTemplatesRequest) WithRequiredStandards(standards []string) *ListTemplatesRequest {
	r.inner.RequiredStandards = standards
	return r
}

func (r *ListTemplatesRequest) WithPageSize(size int32) *ListTemplatesRequest {
	r.inner.PageSize = size
	return r
}

func (r *ListTemplatesRequest) WithPageToken(token string) *ListTemplatesRequest {
	r.inner.PageToken = token
	return r
}

func (r *ListTemplatesRequest) build() *services.ListTemplatesRequest { return r.inner }

// ── GetTemplate ───────────────────────────────────────────────────────────────

type GetTemplateRequest struct {
	inner *services.GetTemplateRequest
}

func NewGetTemplateRequest(templateID string) *GetTemplateRequest {
	return &GetTemplateRequest{inner: &services.GetTemplateRequest{TemplateId: templateID}}
}

func (r *GetTemplateRequest) build() *services.GetTemplateRequest { return r.inner }

// ── ListScopes ────────────────────────────────────────────────────────────────

type ListScopesRequest struct {
	inner *services.ListScopesRequest
}

func NewListScopesRequest() *ListScopesRequest {
	return &ListScopesRequest{inner: &services.ListScopesRequest{}}
}

func (r *ListScopesRequest) build() *services.ListScopesRequest { return r.inner }
