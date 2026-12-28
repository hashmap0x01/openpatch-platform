package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

func (a *API) listRingProbes(w http.ResponseWriter, r *http.Request) {
	probes, err := a.store.ListHealthProbes(r.Context(), r.PathValue("id"))
	if err != nil {
		a.log.Error("list health probes", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list health probes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"probes": probes, "total": len(probes)})
}

func (a *API) createRingProbe(w http.ResponseWriter, r *http.Request) {
	var in model.HealthProbe
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	in.Enabled = true
	if err := ValidateHealthProbe(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_probe", err.Error())
		return
	}
	actor, _ := a.actor(r)
	probe, err := a.store.CreateHealthProbe(r.Context(), r.PathValue("id"), in, actor, clientIP(r))
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "patch ring not found")
		case errors.Is(err, store.ErrProbeDuplicate):
			writeError(w, http.StatusConflict, "probe_exists", err.Error())
		default:
			a.log.Error("create health probe", "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not save the health probe")
		}
		return
	}
	a.publish("rings.changed", map[string]any{"ring_id": r.PathValue("id"), "action": "probe_created"})
	writeJSON(w, http.StatusCreated, map[string]any{"probe": probe})
}

func (a *API) deleteRingProbe(w http.ResponseWriter, r *http.Request) {
	actor, _ := a.actor(r)
	err := a.store.DeleteHealthProbe(r.Context(), r.PathValue("id"), strings.TrimSpace(r.PathValue("probeId")), actor, clientIP(r))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "health probe not found in this ring")
			return
		}
		a.log.Error("delete health probe", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not delete the health probe")
		return
	}
	a.publish("rings.changed", map[string]any{"ring_id": r.PathValue("id"), "action": "probe_deleted"})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}
