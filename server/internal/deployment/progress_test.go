package deployment

import (
	"testing"

	"github.com/openpatch/server/internal/model"
)

func TestApplyProgressSeparatesPendingFromOffline(t *testing.T) {
	job := &model.DeploymentJob{
		Targets: []model.DeploymentTarget{
			{Hostname: "online-1"},
			{Hostname: "offline-1"},
			{Hostname: "pending-1"},
			{Hostname: "missing-1"},
		},
	}
	states := map[string]model.NodeEnrollmentState{
		"online-1":  {NodeID: "1", Enrolled: true, Status: "online", AgentVersion: "1.8.2"},
		"offline-1": {NodeID: "2", Enrolled: true, Status: "offline", AgentVersion: "1.8.2"},
		"pending-1": {NodeID: "3", Enrolled: false, Status: "offline"},
	}
	ApplyProgress(job, states)
	if job.TargetCount != 4 || job.EnrolledCount != 2 || job.OnlineCount != 1 || job.PendingCount != 2 {
		t.Fatalf("unexpected counts: %#v", job)
	}
	if job.Progress != 50 {
		t.Fatalf("expected 50%% progress, got %d", job.Progress)
	}
	if job.Targets[0].AgentState != "online" ||
		job.Targets[1].AgentState != "offline" ||
		job.Targets[2].AgentState != "pending_enrollment" ||
		job.Targets[3].AgentState != "pending_enrollment" {
		t.Fatalf("unexpected states: %#v", job.Targets)
	}
}
