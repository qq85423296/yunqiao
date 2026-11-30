package channels

import (
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

func testCheck(stage int, observer, source, status string, observedAt time.Time) syncmodel.Check {
	return syncmodel.Check{
		Stage: stage, Observer: observer, Source: source, ObservedAt: observedAt,
		Status: status, Evidence: map[string]string{"detail": "real-test-evidence"},
	}
}

func TestDiagnosticPendingIdempotencyAndMissingExternalStage(t *testing.T) {
	store, now := newTestStore(t)
	if err := store.CreateTask(testTask("diag-one", *now)); err != nil {
		t.Fatal(err)
	}
	pending, err := store.ListPending("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].Status != TaskQueued {
		t.Fatalf("pending tasks = %+v", pending)
	}
	leased, err := store.LeaseTask("diag-one", "boot-a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if leased.Status != TaskLeased || leased.Attempt != 1 || leased.AgentBootID != "boot-a" {
		t.Fatalf("leased task = %+v", leased)
	}
	pending, err = store.ListPending("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("live lease returned as pending: %+v", pending)
	}

	result := syncmodel.DiagnosticResult{
		TaskID: "diag-one", ChannelID: "ch-one",
		Checks: []syncmodel.Check{testCheck(1, "agent:dev-one", "local_service_http", CheckPass, *now)},
	}
	accepted, err := store.RecordResult(result)
	if err != nil || !accepted {
		t.Fatalf("record result accepted=%t err=%v", accepted, err)
	}
	accepted, err = store.RecordResult(result)
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("duplicate task/observer/stage was inserted twice")
	}
	results, err := store.ListResults("diag-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Late {
		t.Fatalf("stored results = %+v", results)
	}
	summary, err := store.Summary("diag-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Stages) != 5 || summary.Stages[0].Status != CheckPass || summary.Status != TaskRunning {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	for stage := 1; stage <= 3; stage++ {
		if summary.Stages[stage].Status != CheckNotRun {
			t.Fatalf("missing stage %d status = %s", stage+1, summary.Stages[stage].Status)
		}
	}
	if summary.Stages[4].Status != CheckUnverified || len(summary.Stages[4].Results) != 0 {
		t.Fatalf("missing external evidence was not unverified: %+v", summary.Stages[4])
	}
}

func TestDiagnosticRelayEvidenceBeforeLeaseKeepsTaskPending(t *testing.T) {
	store, now := newTestStore(t)
	if err := store.CreateTask(testTask("diag-relay-first", *now)); err != nil {
		t.Fatal(err)
	}
	result := syncmodel.DiagnosticResult{
		TaskID: "diag-relay-first", ChannelID: "ch-one",
		Checks: []syncmodel.Check{testCheck(3, "relay:relay-one", "frps_admin", CheckFail, *now)},
	}
	if accepted, err := store.RecordResult(result); err != nil || !accepted {
		t.Fatalf("relay evidence accepted=%t err=%v", accepted, err)
	}
	pending, err := store.ListPending("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].TaskID != "diag-relay-first" || pending[0].Status != TaskQueued {
		t.Fatalf("relay evidence hid the unleased agent task: %+v", pending)
	}
	if _, err := store.LeaseTask("diag-relay-first", "boot-a", time.Minute); err != nil {
		t.Fatalf("agent could not lease after relay evidence: %v", err)
	}
}

func TestDiagnosticLateResultCannotOverwriteConclusion(t *testing.T) {
	store, now := newTestStore(t)
	task := testTask("diag-late", *now)
	task.LeaseExpiresAt = now.Add(time.Second)
	task.TimeoutSeconds = 5
	if err := store.CreateTask(task); err != nil {
		t.Fatal(err)
	}
	onTime := syncmodel.DiagnosticResult{
		TaskID: "diag-late", ChannelID: "ch-one",
		Checks: []syncmodel.Check{testCheck(1, "agent:dev-one", "local_service_http", CheckPass, *now)},
	}
	if accepted, err := store.RecordResult(onTime); err != nil || !accepted {
		t.Fatalf("on-time result accepted=%t err=%v", accepted, err)
	}

	*now = now.Add(2 * time.Second)
	pending, err := store.ListPending("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("expired lease was not recoverable: %+v", pending)
	}
	lateDuplicate := onTime
	lateDuplicate.Checks = []syncmodel.Check{testCheck(1, "agent:dev-one", "local_service_http", CheckFail, *now)}
	accepted, err := store.RecordResult(lateDuplicate)
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("late duplicate replaced an on-time conclusion")
	}
	results, err := store.ListResults("diag-late")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Check.Status != CheckPass || results[0].Late {
		t.Fatalf("late duplicate changed result: %+v", results)
	}

	*now = now.Add(4 * time.Second)
	expired, err := store.ExpireTasks()
	if err != nil {
		t.Fatal(err)
	}
	if expired != 1 {
		t.Fatalf("expired tasks = %d, want 1", expired)
	}
	lateNewStage := syncmodel.DiagnosticResult{
		TaskID: "diag-late", ChannelID: "ch-one",
		Checks: []syncmodel.Check{testCheck(2, "agent:dev-one", "frpc_admin", CheckFail, *now)},
	}
	accepted, err = store.RecordResult(lateNewStage)
	if err != nil || !accepted {
		t.Fatalf("late historical evidence accepted=%t err=%v", accepted, err)
	}
	summary, err := store.Summary("diag-late")
	if err != nil {
		t.Fatal(err)
	}
	if summary.Status != TaskTimeout || summary.Stages[0].Status != CheckPass || summary.Stages[1].Status != CheckStale {
		t.Fatalf("late result overwrote task conclusion: %+v", summary)
	}
	if !summary.Stages[1].Results[0].Late {
		t.Fatalf("late evidence was not marked late: %+v", summary.Stages[1].Results[0])
	}
}

func TestDiagnosticFifthStageRequiresIndependentExternalProbe(t *testing.T) {
	store, now := newTestStore(t)
	if err := store.CreateTask(testTask("diag-external", *now)); err != nil {
		t.Fatal(err)
	}
	managementClaim := syncmodel.DiagnosticResult{
		TaskID: "diag-external", ChannelID: "ch-one",
		Checks: []syncmodel.Check{testCheck(5, "management", "management_http", CheckPass, *now)},
	}
	if accepted, err := store.RecordResult(managementClaim); err != nil || !accepted {
		t.Fatalf("management result accepted=%t err=%v", accepted, err)
	}
	summary, err := store.Summary("diag-external")
	if err != nil {
		t.Fatal(err)
	}
	if summary.Stages[4].Status != CheckUnverified ||
		summary.Stages[4].Results[0].Check.Status != CheckUnverified {
		t.Fatalf("management claim became external proof: %+v", summary.Stages[4])
	}

	external := syncmodel.DiagnosticResult{
		TaskID: "diag-external", ChannelID: "ch-one",
		Checks: []syncmodel.Check{testCheck(5, "external:probe-one", "external_http", CheckPass, *now)},
	}
	if accepted, err := store.RecordResult(external); err != nil || !accepted {
		t.Fatalf("external result accepted=%t err=%v", accepted, err)
	}
	summary, err = store.Summary("diag-external")
	if err != nil {
		t.Fatal(err)
	}
	if summary.Stages[4].Status != CheckPass {
		t.Fatalf("valid external evidence was not aggregated: %+v", summary.Stages[4])
	}
}
