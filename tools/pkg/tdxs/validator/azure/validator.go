package azure

import (
	"context"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
	tundraverifier "github.com/Hyodar/tundra/tools/pkg/attestation/verifier"

	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/logger"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/validator"
)

type AzureValidator struct {
	validator.Validator

	logger  logger.Logger
	backend tundraverifier.Verifier
}

type AzureValidatorConfig struct {
	ExpectedMeasurements *attestation.TDXMeasurements `yaml:"expected_measurements,omitempty"`
	ExpectedPCRs         map[string]string            `yaml:"expected_pcrs,omitempty"`
	CheckRevocations     bool                         `yaml:"check_revocations,omitempty"`
	GetCollateral        bool                         `yaml:"get_collateral,omitempty"`
}

func NewAzureValidator(cfg *AzureValidatorConfig, logger logger.Logger) *AzureValidator {
	opts := tundraverifier.AzureTDXVerifyOptions{}
	if cfg != nil {
		opts.ExpectedMeasurements = cfg.ExpectedMeasurements
		opts.ExpectedPCRs = cfg.ExpectedPCRs
		opts.CheckRevocations = cfg.CheckRevocations
		opts.GetCollateral = cfg.GetCollateral
	}
	return &AzureValidator{
		backend: tundraverifier.NewAzureTDXVerifier(opts),
		logger:  logger,
	}
}

func (v *AzureValidator) Start(_ context.Context) error {
	return nil
}

func (v *AzureValidator) Validate(ctx context.Context, req *api.ValidateRequest) *api.ValidateResponse {
	return validator.ValidateWith(ctx, v.backend, req)
}
