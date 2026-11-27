package gcp

import (
	"context"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
	tundraverifier "github.com/Hyodar/tundra/tools/pkg/attestation/verifier"

	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/logger"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/validator"
)

type GCPValidator struct {
	validator.Validator

	logger  logger.Logger
	backend tundraverifier.Verifier
}

type GCPValidatorConfig struct {
	ExpectedMeasurements *attestation.TDXMeasurements `yaml:"expected_measurements,omitempty"`
	CheckRevocations     bool                         `yaml:"check_revocations,omitempty"`
	GetCollateral        bool                         `yaml:"get_collateral,omitempty"`
}

func NewGCPValidator(cfg *GCPValidatorConfig, logger logger.Logger) *GCPValidator {
	opts := tundraverifier.GCPTDXVerifyOptions{}
	if cfg != nil {
		opts.ExpectedMeasurements = cfg.ExpectedMeasurements
		opts.CheckRevocations = cfg.CheckRevocations
		opts.GetCollateral = cfg.GetCollateral
	}
	return &GCPValidator{
		backend: tundraverifier.NewGCPTDXVerifier(opts),
		logger:  logger,
	}
}

func (v *GCPValidator) Start(_ context.Context) error {
	return nil
}

func (v *GCPValidator) Validate(ctx context.Context, req *api.ValidateRequest) *api.ValidateResponse {
	return validator.ValidateWith(ctx, v.backend, req)
}
