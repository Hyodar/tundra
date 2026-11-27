package validator

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
	tundraverifier "github.com/Hyodar/tundra/tools/pkg/attestation/verifier"
	"github.com/Hyodar/tundra/tools/pkg/tdxs/api"
)

type Validator interface {
	Start(ctx context.Context) error
	Validate(ctx context.Context, req *api.ValidateRequest) *api.ValidateResponse
}

// ValidateWith unmarshals req.Document and runs backend.Verify, returning the
// uniform tdxs ValidateResponse shared by every validator implementation.
func ValidateWith(ctx context.Context, backend tundraverifier.Verifier, req *api.ValidateRequest) *api.ValidateResponse {
	if backend == nil {
		return &api.ValidateResponse{Error: fmt.Errorf("backend not initialized")}
	}
	if req.Document == nil {
		return &api.ValidateResponse{Error: fmt.Errorf("document is nil")}
	}
	var doc attestation.AttestationDocument
	if err := json.Unmarshal(req.Document, &doc); err != nil {
		return &api.ValidateResponse{Error: fmt.Errorf("unmarshal attestation document: %w", err)}
	}
	result, err := backend.Verify(ctx, &doc, req.Nonce)
	if err != nil {
		return &api.ValidateResponse{Error: err}
	}
	if !result.Valid {
		return &api.ValidateResponse{Error: result.Error}
	}
	return &api.ValidateResponse{UserData: doc.UserData, Valid: true}
}

type ValidatorType string

const (
	ValidatorTypeAzure     ValidatorType = "azure"
	ValidatorTypeGCP       ValidatorType = "gcp"
	ValidatorTypeSimulator ValidatorType = "simulator"
	ValidatorTypeTDX       ValidatorType = "tdx"
)
