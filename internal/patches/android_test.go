package patches

import (
	"testing"
	"time"
)

func TestReadAndroidPatch(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	fresh := Assessment{Updates: []Update{}}
	readAndroidPatch(&fresh, androidPatchProps{
		release:       "15",
		buildID:       "AP3A.241105.008",
		securityPatch: "2026-11-05",
	}, now)
	if fresh.OS.ID != "android" || fresh.OS.Version != "15" || fresh.OS.Build != "AP3A.241105.008" ||
		fresh.AssessmentStatus != Complete || fresh.Metadata.Status != Current || fresh.AssessedAt == nil || len(fresh.Updates) != 0 {
		t.Fatalf("unexpected fresh Android patch assessment: %+v", fresh)
	}

	stale := Assessment{Updates: []Update{}}
	readAndroidPatch(&stale, androidPatchProps{
		release:       "13",
		buildID:       "TQ3A.230805.001",
		securityPatch: "2025-01-05",
	}, now)
	if stale.AssessmentStatus != Partial || stale.Metadata.Status != Stale || len(stale.Updates) != 1 || stale.Updates[0].InstalledVersion != "2025-01-05" {
		t.Fatalf("expected stale Android patch assessment: %+v", stale)
	}

	missing := Assessment{Updates: []Update{}}
	readAndroidPatch(&missing, androidPatchProps{release: "15"}, now)
	if missing.AssessmentStatus != Unknown || missing.AssessedAt != nil {
		t.Fatalf("missing patch date should be Unknown: %+v", missing)
	}
}
