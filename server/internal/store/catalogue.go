package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/openpatch/server/internal/model"
)

var (
	ErrCatalogueDuplicate = errors.New("catalogue entry already exists")
	ErrCatalogueNotFound  = errors.New("catalogue app or artifact not found")
)

func (s *Store) ListCatalogueApps(ctx context.Context) ([]model.CatalogueApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT app_key, name, vendor, category, description, homepage, platforms, detect_names, created_at, updated_at
		FROM app_catalogue ORDER BY category, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.CatalogueApp{}
	index := map[string]int{}
	for rows.Next() {
		var app model.CatalogueApp
		var platforms, names []byte
		if err := rows.Scan(&app.AppKey, &app.Name, &app.Vendor, &app.Category, &app.Description,
			&app.Homepage, &platforms, &names, &app.CreatedAt, &app.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(platforms, &app.Platforms)
		_ = json.Unmarshal(names, &app.DetectNames)
		app.Releases = []model.AppRelease{}
		index[app.AppKey] = len(out)
		out = append(out, app)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	relRows, err := s.pool.Query(ctx, `
		SELECT r.id::text, r.app_key, COALESCE(a.name,''), r.platform, r.version, r.cache_id::text,
		       r.file_name, r.sha256, r.silent_args, r.uninstall_args, r.rollback_mode,
		       r.published, r.published_by, r.created_at, r.updated_at
		FROM app_releases r JOIN app_catalogue a ON a.app_key = r.app_key
		ORDER BY r.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer relRows.Close()
	for relRows.Next() {
		rel, err := scanAppRelease(relRows)
		if err != nil {
			return nil, err
		}
		if i, ok := index[rel.AppKey]; ok {
			out[i].Releases = append(out[i].Releases, *rel)
		}
	}
	return out, relRows.Err()
}

func scanAppRelease(row pgx.Row) (*model.AppRelease, error) {
	var rel model.AppRelease
	var silent, uninstall []byte
	if err := row.Scan(&rel.ID, &rel.AppKey, &rel.AppName, &rel.Platform, &rel.Version,
		&rel.CacheID, &rel.FileName, &rel.SHA256, &silent, &uninstall, &rel.RollbackMode,
		&rel.Published, &rel.PublishedBy, &rel.CreatedAt, &rel.UpdatedAt); err != nil {
		return nil, err
	}
	rel.SilentArgs = []string{}
	rel.UninstallArgs = []string{}
	_ = json.Unmarshal(silent, &rel.SilentArgs)
	_ = json.Unmarshal(uninstall, &rel.UninstallArgs)
	return &rel, nil
}

func (s *Store) CreateCatalogueApp(ctx context.Context, in model.AppCatalogueInput) (*model.CatalogueApp, error) {
	in.AppKey = strings.ToLower(strings.TrimSpace(in.AppKey))
	in.Name = strings.TrimSpace(in.Name)
	in.Vendor = strings.TrimSpace(in.Vendor)
	in.Category = strings.ToLower(strings.TrimSpace(in.Category))
	if in.Category == "" {
		in.Category = "utility"
	}
	if in.AppKey == "" || in.Name == "" {
		return nil, errors.New("app_key and name are required")
	}
	if len(in.Platforms) == 0 {
		in.Platforms = []string{"windows", "linux", "macos"}
	}
	for _, p := range in.Platforms {
		if p != "windows" && p != "linux" && p != "macos" {
			return nil, errors.New("platforms must be windows, linux or macos")
		}
	}
	if len(in.DetectNames) == 0 {
		in.DetectNames = []string{in.Name}
	}
	platforms, _ := json.Marshal(in.Platforms)
	names, _ := json.Marshal(in.DetectNames)
	app, err := scanCatalogueApp(s.pool.QueryRow(ctx, `
		INSERT INTO app_catalogue (app_key, name, vendor, category, description, homepage, platforms, detect_names)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb)
		RETURNING app_key, name, vendor, category, description, homepage, platforms, detect_names, created_at, updated_at`,
		in.AppKey, in.Name, in.Vendor, in.Category, in.Description, in.Homepage, string(platforms), string(names)))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrCatalogueDuplicate
		}
		return nil, err
	}
	app.Releases = []model.AppRelease{}
	return app, nil
}

func scanCatalogueApp(row pgx.Row) (*model.CatalogueApp, error) {
	var app model.CatalogueApp
	var platforms, names []byte
	if err := row.Scan(&app.AppKey, &app.Name, &app.Vendor, &app.Category, &app.Description,
		&app.Homepage, &platforms, &names, &app.CreatedAt, &app.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(platforms, &app.Platforms)
	_ = json.Unmarshal(names, &app.DetectNames)
	return &app, nil
}

// CreateAppRelease attaches an already cached, checksum-verified artifact to a
// catalogue app/platform/version with its silent install and rollback recipe.
func (s *Store) CreateAppRelease(ctx context.Context, in model.AppReleaseInput, actor, ip string) (*model.AppRelease, error) {
	in.AppKey = strings.ToLower(strings.TrimSpace(in.AppKey))
	in.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	in.Version = strings.TrimSpace(in.Version)
	in.CacheID = strings.TrimSpace(in.CacheID)
	in.RollbackMode = strings.ToLower(strings.TrimSpace(in.RollbackMode))
	if in.RollbackMode == "" {
		in.RollbackMode = "none"
	}
	if in.AppKey == "" || in.Platform == "" || in.Version == "" || in.CacheID == "" {
		return nil, errors.New("app_key, platform, version and cache_id are required")
	}
	if in.Platform != "windows" && in.Platform != "linux" && in.Platform != "macos" {
		return nil, errors.New("platform must be windows, linux or macos")
	}
	if in.RollbackMode != "none" && in.RollbackMode != "script" && in.RollbackMode != "msi" {
		return nil, errors.New("rollback_mode must be none, script or msi")
	}
	var appExists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM app_catalogue WHERE app_key = $1)`, in.AppKey).Scan(&appExists); err != nil {
		return nil, err
	}
	if !appExists {
		return nil, ErrCatalogueNotFound
	}
	var cacheOSType, sha, objectKey, status string
	err := s.pool.QueryRow(ctx, `
		SELECT os_type, sha256_hash, minio_object_key, download_status
		FROM patch_cache WHERE id::text = $1`, in.CacheID).Scan(&cacheOSType, &sha, &objectKey, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrCatalogueNotFound
	}
	if err != nil {
		return nil, err
	}
	if status != "cached" || strings.TrimSpace(sha) == "" {
		return nil, errors.New("cache artifact must be cached with a checksum before publishing")
	}
	if cacheOSType != in.Platform && cacheOSType != "any" {
		return nil, fmt.Errorf("cache artifact os_type %q does not match release platform %q", cacheOSType, in.Platform)
	}
	fileName := strings.TrimSpace(in.FileName)
	if fileName == "" {
		fileName = filepath.Base(objectKey)
	}
	if in.SilentArgs == nil {
		in.SilentArgs = []string{}
	}
	if in.UninstallArgs == nil {
		in.UninstallArgs = []string{}
	}
	silent, _ := json.Marshal(in.SilentArgs)
	uninstall, _ := json.Marshal(in.UninstallArgs)
	rel, err := scanAppRelease(s.pool.QueryRow(ctx, `
		INSERT INTO app_releases (app_key, platform, version, cache_id, sha256, file_name,
		                          silent_args, uninstall_args, rollback_mode, published_by)
		VALUES ($1, $2, $3, $4::uuid, $5, $6, $7::jsonb, $8::jsonb, $9, $10)
		RETURNING id::text, app_key, (SELECT name FROM app_catalogue WHERE app_key = $1),
		          platform, version, cache_id::text, file_name, sha256, silent_args,
		          uninstall_args, rollback_mode, published, published_by, created_at, updated_at`,
		in.AppKey, in.Platform, in.Version, in.CacheID, sha, fileName,
		string(silent), string(uninstall), in.RollbackMode, actor))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrCatalogueDuplicate
		}
		return nil, err
	}
	_ = s.RecordAudit(ctx, actor, "user", "app_catalogue.release_published", "app_release", rel.ID, ip,
		map[string]any{"app_key": rel.AppKey, "platform": rel.Platform, "version": rel.Version,
			"cache_id": rel.CacheID, "sha256": rel.SHA256, "rollback_mode": rel.RollbackMode})
	return rel, nil
}

// SyncAppPatchesForNode creates pending third-party patches for installed apps
// whose detected version differs from the newest catalogue release. Apps that
// are not installed are left alone (catalogue v1 upgrades what is present).
func (s *Store) SyncAppPatchesForNode(ctx context.Context, nodeID string) (int, error) {
	var osType string
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(os_type,'') FROM nodes WHERE id::text = $1`, nodeID).Scan(&osType); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if osType != "windows" && osType != "linux" && osType != "macos" {
		return 0, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (r.app_key)
		       a.app_key, a.name, a.detect_names, r.id::text, r.version, r.cache_id::text,
		       r.file_name, r.sha256, r.silent_args, r.uninstall_args, r.rollback_mode
		FROM app_releases r
		JOIN app_catalogue a ON a.app_key = r.app_key
		JOIN patch_cache c ON c.id = r.cache_id
		WHERE r.platform = $1 AND r.published AND c.download_status = 'cached'
		ORDER BY r.app_key, r.created_at DESC`, osType)
	if err != nil {
		return 0, err
	}
	type candidate struct {
		appKey, name, releaseID, version, cacheID, fileName, sha256, rollbackMode string
		detectNames, silentArgs, uninstallArgs                                    []string
	}
	candidates := []candidate{}
	for rows.Next() {
		var c candidate
		var detect, silent, uninstall []byte
		if err := rows.Scan(&c.appKey, &c.name, &detect, &c.releaseID, &c.version, &c.cacheID,
			&c.fileName, &c.sha256, &silent, &uninstall, &c.rollbackMode); err != nil {
			rows.Close()
			return 0, err
		}
		_ = json.Unmarshal(detect, &c.detectNames)
		_ = json.Unmarshal(silent, &c.silentArgs)
		_ = json.Unmarshal(uninstall, &c.uninstallArgs)
		candidates = append(candidates, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	installed := map[string]string{}
	appRows, err := s.pool.Query(ctx, `SELECT lower(name), version FROM installed_apps WHERE node_id = $1::uuid`, nodeID)
	if err != nil {
		return 0, err
	}
	for appRows.Next() {
		var name, version string
		if err := appRows.Scan(&name, &version); err != nil {
			appRows.Close()
			return 0, err
		}
		installed[strings.TrimSpace(name)] = strings.TrimSpace(version)
	}
	appRows.Close()
	if err := appRows.Err(); err != nil {
		return 0, err
	}
	created := 0
	for _, c := range candidates {
		currentVersion := ""
		for _, detect := range c.detectNames {
			if v, ok := installed[strings.ToLower(strings.TrimSpace(detect))]; ok {
				currentVersion = v
				break
			}
		}
		if currentVersion == "" {
			if v, ok := installed[strings.ToLower(c.name)]; ok {
				currentVersion = v
			}
		}
		if currentVersion == "" {
			continue
		}
		advisory := "APP:" + c.appKey + ":" + c.releaseID
		if strings.EqualFold(strings.TrimSpace(currentVersion), strings.TrimSpace(c.version)) {
			_, _ = s.pool.Exec(ctx, `
				DELETE FROM available_patches p
				WHERE p.node_id = $1::uuid AND p.app_key = $2 AND p.status IN ('pending','approved','cached_ready')
				  AND NOT EXISTS (SELECT 1 FROM agent_tasks t WHERE t.patch_id = p.id AND t.status IN ('pending','claimed','running'))`,
				nodeID, c.appKey)
			continue
		}
		recipe, _ := json.Marshal(map[string]any{
			"app_key": c.appKey, "file_name": c.fileName, "silent_args": c.silentArgs,
			"uninstall_args": c.uninstallArgs, "rollback_mode": c.rollbackMode,
		})
		// Supersede older pending/approved rows for the same app (never with a live task).
		_, _ = s.pool.Exec(ctx, `
			DELETE FROM available_patches p
			WHERE p.node_id = $1::uuid AND p.app_key = $2 AND p.target_version <> $3
			  AND p.status IN ('pending','approved','cached_ready')
			  AND NOT EXISTS (SELECT 1 FROM agent_tasks t WHERE t.patch_id = p.id AND t.status IN ('pending','claimed','running'))`,
			nodeID, c.appKey, c.version)
		var existing bool
		if err := s.pool.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM available_patches p
				WHERE p.node_id = $1::uuid AND p.app_key = $2 AND p.target_version = $3
				  AND p.status IN ('pending','approved','cached_ready','scheduled','installing','installed')
			)`, nodeID, c.appKey, c.version).Scan(&existing); err != nil {
			return created, err
		}
		if existing {
			_, _ = s.pool.Exec(ctx, `
				UPDATE available_patches SET current_version = $4, patch_cache_id = $5::uuid,
				       recipe = $6::jsonb, updated_at = now()
				WHERE node_id = $1::uuid AND app_key = $2 AND target_version = $3 AND status = 'pending'`,
				nodeID, c.appKey, c.version, currentVersion, c.cacheID, string(recipe))
			continue
		}
		tag, err := s.pool.Exec(ctx, `
			INSERT INTO available_patches (
				node_id, patch_cache_id, package_name, current_version, target_version,
				severity, advisory_id, is_security, status, app_key, recipe
			) VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'medium', $6, true, 'pending', $7, $8::jsonb)`,
			nodeID, c.cacheID, c.name, currentVersion, c.version, advisory, c.appKey, string(recipe))
		if err != nil {
			return created, err
		}
		created += int(tag.RowsAffected())
	}
	return created, nil
}

func (s *Store) SyncAllAppPatches(ctx context.Context) (int, int, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM nodes WHERE os_type IN ('windows','linux','macos')`)
	if err != nil {
		return 0, 0, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	created := 0
	for _, id := range ids {
		n, err := s.SyncAppPatchesForNode(ctx, id)
		if err != nil {
			return len(ids), created, err
		}
		created += n
	}
	return len(ids), created, nil
}
