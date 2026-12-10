package deployment

import (
	"strings"

	"github.com/openpatch/server/internal/model"
)

// ApplyProgress overlays live node state on a job's stored targets. The result
// is what the console shows: how many targets have enrolled, how many are
// heartbeating right now, and which ones still need the agent installed.
func ApplyProgress(job *model.DeploymentJob, states map[string]model.NodeEnrollmentState) {
	if job == nil {
		return
	}
	enrolled, online, pending := 0, 0, 0
	for i := range job.Targets {
		target := &job.Targets[i]
		state, ok := states[strings.ToLower(strings.TrimSpace(target.Hostname))]
		if !ok && target.FQDN != "" {
			state, ok = states[strings.ToLower(strings.TrimSpace(target.FQDN))]
		}
		if !ok {
			target.Enrolled = false
			target.AgentState = "pending_enrollment"
			target.NodeID = ""
			target.AgentVersion = ""
			target.LastSeen = nil
			target.LastSeenAgo = nil
			pending++
			continue
		}
		target.NodeID = state.NodeID
		target.Enrolled = state.Enrolled
		target.AgentVersion = state.AgentVersion
		target.LastSeen = state.LastSeen
		target.LastSeenAgo = state.LastSeenAgo
		if target.Ring == "" {
			target.Ring = state.RingID
		}
		switch {
		case !state.Enrolled:
			target.AgentState = "pending_enrollment"
			pending++
		case strings.EqualFold(state.Status, "online"), strings.EqualFold(state.Status, "patching"),
			strings.EqualFold(state.Status, "reboot_required"):
			target.AgentState = "online"
			enrolled++
			online++
		default:
			target.AgentState = "offline"
			enrolled++
		}
	}
	job.TargetCount = len(job.Targets)
	job.EnrolledCount = enrolled
	job.OnlineCount = online
	job.PendingCount = pending
	if job.TargetCount == 0 {
		job.Progress = 0
	} else {
		job.Progress = int((enrolled*100 + job.TargetCount/2) / job.TargetCount)
	}
}
