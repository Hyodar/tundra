package tdx

import (
	"context"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
	tundraverifier "github.com/Hyodar/tundra/tools/pkg/attestation/verifier"

	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/logger"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/validator"
)

type TDXValidator struct {
	validator.Validator

	logger  logger.Logger
	backend tundraverifier.Verifier
}

type TDXValidatorConfig struct {
	ExpectedMeasurements *attestation.TDXMeasurements `yaml:"expected_measurements,omitempty"`
	CheckRevocations     bool                         `yaml:"check_revocations,omitempty"`
	GetCollateral        bool                         `yaml:"get_collateral,omitempty"`
}

func NewTDXValidator(cfg *TDXValidatorConfig, logger logger.Logger) *TDXValidator {
	opts := tundraverifier.TDXVerifyOptions{}
	if cfg != nil {
		opts.ExpectedMeasurements = cfg.ExpectedMeasurements
		opts.CheckRevocations = cfg.CheckRevocations
		opts.GetCollateral = cfg.GetCollateral
	}
	return &TDXValidator{
		backend: tundraverifier.NewTDXVerifier(opts),
		logger:  logger,
	}
}

func (v *TDXValidator) Start(_ context.Context) error {
	return nil
}

func (v *TDXValidator) Validate(ctx context.Context, req *api.ValidateRequest) *api.ValidateResponse {
	return validator.ValidateWith(ctx, v.backend, req)
}
