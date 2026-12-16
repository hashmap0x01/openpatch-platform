package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/openpatch/server/internal/catalogue"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

func (a *API) catalogueResponse(ctx context.Context) (map[string]any, error) {
	apps, err := a.store.ListCatalogueApps(ctx)
	if err != nil {
		return nil, err
	}
	releaseCount := 0
	for i := range apps {
		releaseCount += len(apps[i].Releases)
	}
	keyID, publicKey := "", ""
	if a.catalogueSigner != nil {
		keyID = a.catalogueSigner.KeyID
		publicKey = a.catalogueSigner.PublicBase64
	}
	return map[string]any{
		"apps": apps, "total": len(apps), "release_count": releaseCount,
		"key_id": keyID, "public_key_base64": publicKey,
		"manifest_url":    "/api/v1/app-catalogue/manifest",
		"signing_key_url": "/api/v1/app-catalogue/signing-key",
		"note":            "Starter app definitions ship without versions or checksums. Upload a vendor installer to patch_cache and publish a release; the manifest is signed with a persistent Ed25519 catalogue key.",
	}, nil
}

func (a *API) listAppCatalogue(w http.ResponseWriter, r *http.Request) {
	payload, err := a.catalogueResponse(r.Context())
	if err != nil {
		a.log.Error("list app catalogue", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list the app catalogue")
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (a *API) catalogueSigningKey(w http.ResponseWriter, r *http.Request) {
	if a.catalogueSigner == nil {
		writeError(w, http.StatusInternalServerError, "catalogue_signer_missing", "catalogue signing key is not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"algorithm": "ed25519", "key_id": a.catalogueSigner.KeyID,
		"public_key_base64": a.catalogueSigner.PublicBase64,
		"manifest_url":      "/api/v1/app-catalogue/manifest",
		"note":              "Verify the manifest envelope with the public key; pin it in deployment tooling.",
	})
}

func (a *API) catalogueManifest(w http.ResponseWriter, r *http.Request) {
	if a.catalogueSigner == nil {
		writeError(w, http.StatusInternalServerError, "catalogue_signer_missing", "catalogue signing key is not configured")
		return
	}
	apps, err := a.store.ListCatalogueApps(r.Context())
	if err != nil {
		a.log.Error("load catalogue for manifest", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not build the catalogue manifest")
		return
	}
	entries := make([]catalogue.ManifestEntry, 0, len(apps))
	for _, app := range apps {
		entry := catalogue.ManifestEntry{
			AppKey: app.AppKey, Name: app.Name, Vendor: app.Vendor, Category: app.Category,
			Platforms: app.Platforms, DetectNames: app.DetectNames,
			Releases: []catalogue.ManifestRelease{},
		}
		for _, rel := range app.Releases {
			if !rel.Published {
				continue
			}
			entry.Releases = append(entry.Releases, catalogue.ManifestRelease{
				ID: rel.ID, Platform: rel.Platform, Version: rel.Version, CacheID: rel.CacheID,
				FileName: rel.FileName, SHA256: rel.SHA256, SilentArgs: rel.SilentArgs,
				UninstallArgs: rel.UninstallArgs, RollbackMode: rel.RollbackMode,
			})
		}
		entries = append(entries, entry)
	}
	body, err := catalogue.BuildManifest(a.catalogueSigner, entries, time.Now().UTC())
	if err != nil {
		a.log.Error("sign catalogue manifest", "error", err)
		writeError(w, http.StatusInternalServerError, "sign_error", "could not sign the catalogue manifest")
		return
	}
	// Compact signed envelope; do not json.MarshalIndent (it changes payload bytes).
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	_ = json.Valid(body)
}

func (a *API) createCatalogueApp(w http.ResponseWriter, r *http.Request) {
	var in model.AppCatalogueInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	app, err := a.store.CreateCatalogueApp(r.Context(), in)
	if err != nil {
		if errors.Is(err, store.ErrCatalogueDuplicate) {
			writeError(w, http.StatusConflict, "app_exists", "this app_key already exists in the catalogue")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_app", err.Error())
		return
	}
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "app_catalogue.app_added", "app_catalogue", app.AppKey,
		clientIP(r), map[string]any{"name": app.Name, "vendor": app.Vendor, "platforms": app.Platforms})
	a.publish("catalogue.changed", map[string]any{"app_key": app.AppKey})
	writeJSON(w, http.StatusCreated, map[string]any{"app": app})
}

func (a *API) createAppRelease(w http.ResponseWriter, r *http.Request) {
	var in model.AppReleaseInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	actor, _ := a.actor(r)
	release, err := a.store.CreateAppRelease(r.Context(), in, actor, clientIP(r))
	if err != nil {
		switch {
		case errors.Is(err, store.ErrCatalogueNotFound):
			writeError(w, http.StatusNotFound, "not_found", "catalogue app or cached artifact not found")
		case errors.Is(err, store.ErrCatalogueDuplicate):
			writeError(w, http.StatusConflict, "release_exists", "a release for this app, platform and version already exists")
		case strings.Contains(err.Error(), "cache artifact") || strings.Contains(err.Error(), "required") ||
			strings.Contains(err.Error(), "platform must") || strings.Contains(err.Error(), "rollback_mode"):
			writeError(w, http.StatusBadRequest, "invalid_release", err.Error())
		default:
			a.log.Error("publish app release", "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not publish the app release")
		}
		return
	}
	nodes, created, syncErr := a.store.SyncAllAppPatches(r.Context())
	if syncErr != nil {
		a.log.Warn("sync catalogue after release", "error", syncErr)
	}
	a.publish("catalogue.changed", map[string]any{"release_id": release.ID, "app_key": release.AppKey})
	a.publish("patches.changed", map[string]any{"action": "app_release_published", "app_key": release.AppKey})
	writeJSON(w, http.StatusCreated, map[string]any{
		"release": release, "nodes_evaluated": nodes, "patches_created": created,
	})
}

func (a *API) syncAppCatalogue(w http.ResponseWriter, r *http.Request) {
	nodes, created, err := a.store.SyncAllAppPatches(r.Context())
	if err != nil {
		a.log.Error("sync app catalogue", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not evaluate endpoints against the catalogue")
		return
	}
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "app_catalogue.synced", "app_catalogue", "",
		clientIP(r), map[string]any{"nodes_evaluated": nodes, "patches_created": created})
	a.publish("catalogue.changed", map[string]any{"nodes": nodes, "patches": created})
	a.publish("patches.changed", map[string]any{"action": "catalogue_synced", "patches": created})
	writeJSON(w, http.StatusOK, map[string]any{"nodes_evaluated": nodes, "patches_created": created})
}
