package issuer

import (
	"context"
	"encoding/json"

	tundraissuer "github.com/Hyodar/tundra/tools/pkg/attestation/issuer"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
)

type Issuer interface {
	Start(ctx context.Context) error
	Issue(ctx context.Context, req *api.IssueRequest) *api.IssueResponse
	Metadata(ctx context.Context, req *api.MetadataRequest) *api.MetadataResponse
}

// IssueWith delegates quote issuance to backend and marshals the resulting document,
// shared across every tdxs issuer adapter.
func IssueWith(ctx context.Context, backend tundraissuer.Issuer, req *api.IssueRequest) *api.IssueResponse {
	doc, err := backend.Issue(ctx, req.UserData, req.Nonce)
	if err != nil {
		return &api.IssueResponse{Error: err}
	}
	docBytes, err := json.Marshal(doc)
	if err != nil {
		return &api.IssueResponse{Error: err}
	}
	return &api.IssueResponse{Document: docBytes}
}

type IssuerType string

const (
	IssuerTypeAzure     IssuerType = "azure"
	IssuerTypeGCP       IssuerType = "gcp"
	IssuerTypeSimulator IssuerType = "simulator"
	IssuerTypeTDX       IssuerType = "tdx"
)

const (
	MetadataUserData = "userData"
	MetadataNonce    = "nonce"
)
