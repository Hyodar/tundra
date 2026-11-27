package azure

import (
	"context"

	tundraissuer "github.com/Hyodar/tundra/tools/pkg/attestation/issuer"

	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/issuer"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/logger"
)

type AzureIssuer struct {
	issuer.Issuer

	logger  logger.Logger
	backend tundraissuer.Issuer
}

func NewAzureIssuer(logger logger.Logger) (*AzureIssuer, error) {
	backend, err := tundraissuer.NewAzureTDXIssuer()
	if err != nil {
		return nil, err
	}
	return &AzureIssuer{
		backend: backend,
		logger:  logger,
	}, nil
}

func (i *AzureIssuer) Start(_ context.Context) error {
	return nil
}

func (i *AzureIssuer) Issue(ctx context.Context, req *api.IssueRequest) *api.IssueResponse {
	return issuer.IssueWith(ctx, i.backend, req)
}

func (i *AzureIssuer) Metadata(ctx context.Context, req *api.MetadataRequest) *api.MetadataResponse {
	measurements, err := i.backend.Measurements(ctx)
	if err != nil {
		return &api.MetadataResponse{Error: err}
	}
	return &api.MetadataResponse{
		IssuerType: string(issuer.IssuerTypeAzure),
		Metadata:   measurements,
	}
}
