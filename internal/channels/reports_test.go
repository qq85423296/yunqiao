package channels

import (
	"fmt"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

func testReport(bootID string, sequence, observed uint64) syncmodel.ApplyReport {
	return syncmodel.ApplyReport{
		DeviceID: "dev-one", DesiredRevision: observed, ObservedRevision: observed,
		EffectiveHash: fmt.Sprintf("sha256:%s-%d", bootID, sequence),
		AttemptID:     fmt.Sprintf("attempt-%s-%d", bootID, sequence), ReportSeq: sequence,
		AgentBootID: bootID, FrpcBootID: "frpc-one", ApplyState: "applied",
		AgentVersion: "0.1.0", ReportedAt: testNow.Add(time.Duration(sequence) * time.Second),
		LocalChecks: []syncmodel.Check{{
			Stage: 2, Observer: "agent:dev-one", Source: "frpc_admin",
			ObservedAt: testNow, Status: "pass", Evidence: map[string]string{"boot": bootID},
		}},
	}
}

func TestRecordReportRejectsOldBootAndOldSequenceButKeepsHistory(t *testing.T) {
	store, _ := newTestStore(t)
	accepted, err := store.RecordReport(testReport("boot-a", 1, 1))
	if err != nil || !accepted {
		t.Fatalf("first report accepted=%t err=%v", accepted, err)
	}
	accepted, err = store.RecordReport(testReport("boot-a", 1, 99))
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("duplicate report sequence replaced projection")
	}
	accepted, err = store.RecordReport(testReport("boot-a", 2, 2))
	if err != nil || !accepted {
		t.Fatalf("newer report accepted=%t err=%v", accepted, err)
	}
	projection, err := store.Projection("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if projection.ReportSeq != 2 || projection.ObservedRevision != 2 {
		t.Fatalf("projection after newer report = %+v", projection)
	}

	if err := store.RegisterBoot("dev-one", "boot-b"); err != nil {
		t.Fatal(err)
	}
	accepted, err = store.RecordReport(testReport("boot-a", 99, 99))
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("old boot with larger sequence replaced current projection")
	}
	projection, err = store.Projection("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if projection.AgentBootID != "boot-b" || projection.ReportSeq != 0 || projection.ObservedRevision != 0 {
		t.Fatalf("old boot changed new session projection: %+v", projection)
	}

	accepted, err = store.RecordReport(testReport("boot-b", 1, 4))
	if err != nil || !accepted {
		t.Fatalf("current boot report accepted=%t err=%v", accepted, err)
	}
	accepted, err = store.RecordReport(testReport("boot-b", 1, 5))
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("old current-boot sequence was accepted")
	}
	accepted, err = store.RecordReport(testReport("boot-unknown", 100, 100))
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("unregistered boot was guessed to be current")
	}
	projection, err = store.Projection("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if projection.AgentBootID != "boot-b" || projection.ReportSeq != 1 || projection.ObservedRevision != 4 {
		t.Fatalf("stale reports changed projection: %+v", projection)
	}
	history, err := store.ListReports("dev-one", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 7 {
		t.Fatalf("history length = %d, want 7", len(history))
	}
	if history[0].AgentBootID != "boot-unknown" || len(history[0].LocalChecks) != 1 ||
		history[0].AttemptID != "attempt-boot-unknown-100" {
		t.Fatalf("complete report was not retained: %+v", history[0])
	}
}
