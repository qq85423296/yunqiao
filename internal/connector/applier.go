package connector

import (
	"context"
	"fmt"

	"yunqiao/internal/syncmodel"
)

// ApplyOptions identifies one durable configuration application and its report stream.
type ApplyOptions struct {
	DataDir     string
	AgentBootID string
	AttemptID   string
	ReportSeq   uint64
}

// ApplyOutcome is the engine's observed result. EffectiveHash and ApplyState must
// describe the actual engine, not copy the desired envelope on a failed apply.
type ApplyOutcome struct {
	FrpcBootID    string
	EffectiveHash string
	ApplyState    string
	LocalChecks   []syncmodel.Check
}

// Applier is the narrow integration boundary for the official frpc process. The
// connector deliberately does not import internal/frp or any frp Go package.
type Applier interface {
	Apply(context.Context, syncmodel.ConfigEnvelope, ApplyOptions) (ApplyOutcome, error)
	Stop(context.Context) error
}

// FrpcAdminDiagnostics is optionally implemented by an Applier that can observe
// the real frpc Admin API. Without it, diagnostic stage 2 remains unverified.
type FrpcAdminDiagnostics interface {
	ObserveFrpcAdmin(context.Context, syncmodel.DiagnosticTask) ([]syncmodel.Check, error)
}

type unavailableApplier struct{}

func (unavailableApplier) Apply(context.Context, syncmodel.ConfigEnvelope, ApplyOptions) (ApplyOutcome, error) {
	return ApplyOutcome{ApplyState: "apply_failed"}, fmt.Errorf("frpc applier is not integrated")
}

func (unavailableApplier) Stop(context.Context) error { return nil }
