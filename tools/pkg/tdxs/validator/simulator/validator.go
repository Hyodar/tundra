package simulator

import (
	"context"

	tundraverifier "github.com/Hyodar/tundra/tools/pkg/attestation/verifier"

	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/logger"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/validator"
)

type SimulatorValidator struct {
	validator.Validator

	logger  logger.Logger
	backend tundraverifier.Verifier
}

func NewSimulatorValidator(logger logger.Logger) *SimulatorValidator {
	return &SimulatorValidator{
		backend: tundraverifier.NewSimulatorVerifier(),
		logger:  logger,
	}
}

func (v *SimulatorValidator) Start(_ context.Context) error {
	return nil
}

func (v *SimulatorValidator) Validate(ctx context.Context, req *api.ValidateRequest) *api.ValidateResponse {
	return validator.ValidateWith(ctx, v.backend, req)
}
