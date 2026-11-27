package gcp

import (
	"context"

	tundraissuer "github.com/Hyodar/tundra/tools/pkg/attestation/issuer"

	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/issuer"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/logger"
)

type GCPIssuer struct {
	issuer.Issuer

	logger  logger.Logger
	backend tundraissuer.Issuer
}

func NewGCPIssuer(logger logger.Logger) (*GCPIssuer, error) {
	backend, err := tundraissuer.NewGCPTDXIssuer()
	if err != nil {
		return nil, err
	}
	return &GCPIssuer{
		backend: backend,
		logger:  logger,
	}, nil
}

func (i *GCPIssuer) Start(_ context.Context) error {
	return nil
}

func (i *GCPIssuer) Issue(ctx context.Context, req *api.IssueRequest) *api.IssueResponse {
	return issuer.IssueWith(ctx, i.backend, req)
}

func (i *GCPIssuer) Metadata(ctx context.Context, req *api.MetadataRequest) *api.MetadataResponse {
	measurements, err := i.backend.Measurements(ctx)
	if err != nil {
		return &api.MetadataResponse{Error: err}
	}
	return &api.MetadataResponse{
		IssuerType: string(issuer.IssuerTypeGCP),
		Metadata:   measurements,
	}
}
