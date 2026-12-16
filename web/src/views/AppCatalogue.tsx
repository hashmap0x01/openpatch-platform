import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, Loader2, Package, Plus, RefreshCw, ShieldCheck } from "lucide-react";
import { PageHeader, usePermission } from "@/components/Layout";
import { Badge, Card, EmptyState, Modal } from "@/components/ui";
import { useToast } from "@/components/Toast";
import { useFleet } from "@/lib/fleet";
import { createAppRelease, downloadWithToken, loadAppCatalogue, syncCatalogue } from "@/lib/api";
import { fmtDateTime, relTime } from "@/lib/format";
import type { AppRelease, CatalogueApp } from "@/lib/types";

function splitArgs(value: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(value)) !== null) out.push(match[1] ?? match[2] ?? match[3]);
  return out;
}

function platformTone(platform: string): "blue" | "accent" | "neutral" {
  if (platform === "windows") return "blue";
  if (platform === "linux") return "accent";
  return "neutral";
}

export function AppCatalogue() {
  const fleet = useFleet();
  const canWrite = usePermission("apps:write");
  const toast = useToast();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [platform, setPlatform] = useState("all");
  const [category, setCategory] = useState("all");
  const [releaseOpen, setReleaseOpen] = useState(false);
  const [selectedApp, setSelectedApp] = useState<CatalogueApp | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [form, setForm] = useState({
    app_key: "",
    platform: "linux",
    version: "",
    cache_id: "",
    silent_args: "",
    uninstall_args: "",
    rollback_mode: "none",
  });

  const catalogueQuery = useQuery({
    queryKey: ["app-catalogue"],
    queryFn: loadAppCatalogue,
    staleTime: 10_000,
    retry: false,
  });
  const apps = catalogueQuery.data?.apps ?? [];
  const categories = useMemo(() => Array.from(new Set(apps.map((app) => app.category))).sort(), [apps]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps.filter((app) => {
      if (platform !== "all" && !app.platforms.includes(platform)) return false;
      if (category !== "all" && app.category !== category) return false;
      if (q && !`${app.name} ${app.app_key} ${app.vendor} ${app.category} ${app.detect_names.join(" ")}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [apps, search, platform, category]);
  const published = apps.reduce((sum, app) => sum + app.releases.length, 0);
  const cachedArtifacts = fleet.snapshot.cache.filter(
    (item) => item.download_status === "cached" && (item.os_type === form.platform || item.os_type === "any"),
  );
  const selectedCache = fleet.snapshot.cache.find((item) => item.id === form.cache_id);

  const openRelease = (app?: CatalogueApp) => {
    setSelectedApp(app ?? null);
    setForm({
      app_key: app?.app_key ?? apps.find((item) => item.platforms.includes("linux"))?.app_key ?? "",
      platform: app?.platforms[0] ?? "linux",
      version: "",
      cache_id: "",
      silent_args: "",
      uninstall_args: "",
      rollback_mode: "none",
    });
    setReleaseOpen(true);
  };

  const submitRelease = async () => {
    if (!form.app_key || !form.version.trim() || !form.cache_id) {
      toast.push("Missing release fields", "Choose an app, version and cached installer artifact.", "error");
      return;
    }
    setBusy("release");
    try {
      const result = await createAppRelease({
        app_key: form.app_key,
        platform: form.platform,
        version: form.version.trim(),
        cache_id: form.cache_id,
        silent_args: splitArgs(form.silent_args),
        uninstall_args: splitArgs(form.uninstall_args),
        rollback_mode: form.rollback_mode,
      });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["app-catalogue"] }),
        queryClient.invalidateQueries({ queryKey: ["fleet"] }),
      ]);
      toast.push(
        "Release published",
        `${result.release.app_name || form.app_key} ${result.release.version} (${form.platform}). ${result.patches_created} pending patch${result.patches_created === 1 ? "" : "es"} created across ${result.nodes_evaluated} endpoint${result.nodes_evaluated === 1 ? "" : "s"}.`,
        "success",
      );
      setReleaseOpen(false);
    } catch (error) {
      toast.push("Could not publish release", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const sync = async () => {
    setBusy("sync");
    try {
      const result = await syncCatalogue();
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["app-catalogue"] }),
        queryClient.invalidateQueries({ queryKey: ["fleet"] }),
      ]);
      toast.push("Catalogue evaluated", `${result.nodes_evaluated} endpoint(s) checked; ${result.patches_created} pending third-party patch(es) created.`, "success");
    } catch (error) {
      toast.push("Catalogue sync failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const downloadManifest = async () => {
    try {
      await downloadWithToken(`${fleet.base}/api/v1/app-catalogue/manifest`, "openpatch-app-catalogue.json");
      toast.push("Signed manifest downloaded", "Verify the envelope with the catalogue public key shown on this page.", "success");
    } catch (error) {
      toast.push("Download failed", error instanceof Error ? error.message : String(error), "error");
    }
  };

  return (
    <>
      <PageHeader
        title="App catalogue"
        subtitle="Third-party application patching: seeded app definitions, operator-published cached installer releases with silent install and rollback recipes, and a signed manifest"
        badges={<Badge tone={published ? "accent" : "blue"} dot>{published ? `${published} RELEASE${published === 1 ? "" : "S"}` : "STARTER CATALOGUE"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => void downloadManifest()}>
              <Download className="h-3.5 w-3.5" /> Signed manifest
            </button>
            {canWrite && (
              <>
                <button className="btn" onClick={() => void sync()} disabled={busy !== null}>
                  {busy === "sync" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  Sync endpoints
                </button>
                <button className="btn-primary" onClick={() => openRelease()}>
                  <Plus className="h-3.5 w-3.5" /> Publish release
                </button>
              </>
            )}
          </>
        }
      />

      <div className="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card className="xl:col-span-4" title="Catalogue integrity" subtitle="Ed25519-signed manifest of releases and recipes">
          <div className="space-y-2 text-[10.5px] leading-relaxed text-muted">
            <div className="flex items-start gap-2">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <span>The manifest signs app definitions, release versions, artifact SHA-256 checksums, cache IDs and silent/uninstall recipe fields.</span>
            </div>
            <div className="rounded-lg border border-line bg-raised/30 px-2.5 py-2">
              <div className="text-[9px] uppercase tracking-wide text-faint">Signing key</div>
              <div className="mt-0.5 font-mono text-[10px] text-soft">{catalogueQuery.data?.key_id || "—"}</div>
              <div className="mt-1 break-all font-mono text-[9px] text-faint">{catalogueQuery.data?.public_key_base64 || "Signer initialising"}</div>
            </div>
            <p>
              Artifacts are checksum-computed on upload (Patch cache) and bound to the release. Installers execute only from the local cache with recipe arguments passed directly as argv — never interpolated into a shell string.
            </p>
          </div>
        </Card>
        <Card className="xl:col-span-8" title="How third-party patching works" subtitle="Catalogue v1 — upgrade installed apps; nothing is fabricated">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {[
              ["1", "Upload", "Put the vendor installer in Patch cache; the server records its SHA-256."],
              ["2", "Publish", "Create a release for app + platform + version with silent args and rollback mode."],
              ["3", "Detect", "Endpoint inventory matches installed app names against the catalogue."],
              ["4", "Approve & push", "Third-party patches use the normal approval, maintenance-window and ring policy."],
              ["5", "Install / rollback", "Agent verifies cache checksum, runs silent install, reports result. Rollback runs the recipe where supported."],
            ].map(([step, title, body]) => (
              <div key={step} className="rounded-lg border border-line bg-raised/25 px-2.5 py-2">
                <div className="flex items-center gap-1.5 text-[10px] font-semibold text-ink">
                  <span className="flex h-4 w-4 items-center justify-center rounded-full bg-accent/15 text-[9px] text-accent">{step}</span>
                  {title}
                </div>
                <p className="mt-1 text-[9.5px] leading-relaxed text-muted">{body}</p>
              </div>
            ))}
          </div>
          <div className="mt-3 rounded-lg border border-amber/20 bg-amber/[0.04] px-3 py-2 text-[10px] leading-relaxed text-muted">
            Starter definitions ship with names, vendors, categories and detection names only — no release exists until an operator uploads and publishes the real vendor artifact. Rollback is supported for script recipes (<span className="font-mono">artifact rollback</span>) and Windows MSI (<span className="font-mono">msiexec /x</span>); other installer types must be republished as a supported recipe before rollback is claimed.
          </div>
        </Card>
      </div>

      <Card title="Catalogue apps" subtitle={`${apps.length} app definitions · ${published} published release${published === 1 ? "" : "s"}`} bodyClass="p-0"
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            <input className="input h-8 w-44 text-[11px]" placeholder="Search apps…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search catalogue" />
            <select className="input h-8 w-auto text-[11px]" value={platform} onChange={(e) => setPlatform(e.target.value)} aria-label="Filter platform">
              <option value="all">All platforms</option>
              <option value="windows">Windows</option>
              <option value="linux">Linux</option>
              <option value="macos">macOS</option>
            </select>
            <select className="input h-8 w-auto text-[11px]" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Filter category">
              <option value="all">All categories</option>
              {categories.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </div>
        }
      >
        {catalogueQuery.isLoading ? (
          <div className="p-8 text-center text-[11px] text-muted"><Loader2 className="mx-auto mb-2 h-4 w-4 animate-spin" /> Loading catalogue…</div>
        ) : catalogueQuery.error ? (
          <div className="p-8 text-center text-[11px] text-danger">Could not load the catalogue: {catalogueQuery.error instanceof Error ? catalogueQuery.error.message : String(catalogueQuery.error)}</div>
        ) : filtered.length === 0 ? (
          <EmptyState icon={<Package className="h-5 w-5" />} title="No catalogue apps match" body="Clear the search or filters, or add your own app definition through POST /api/v1/app-catalogue/apps." />
        ) : (
          <div className="divide-y divide-softline">
            {filtered.map((app) => (
              <div key={app.app_key} className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[12px] font-medium text-ink">{app.name}</span>
                    <span className="font-mono text-[9.5px] text-faint">{app.app_key}</span>
                    <Badge tone="neutral">{app.category}</Badge>
                    {app.platforms.map((p) => <Badge key={p} tone={platformTone(p)}>{p}</Badge>)}
                  </div>
                  <div className="mt-1 text-[10px] text-muted">
                    {app.vendor || "Unknown vendor"} · detects: <span className="font-mono text-[9.5px]">{app.detect_names.slice(0, 4).join(", ") || app.name}</span>
                  </div>
                  {app.releases.length > 0 ? (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {app.releases.map((rel: AppRelease) => (
                        <span key={rel.id} className="inline-flex items-center gap-1 rounded-md border border-line bg-raised/40 px-2 py-1 text-[9.5px] text-soft" title={`SHA-256 ${rel.sha256}\nSilent args: ${rel.silent_args.join(" ") || "(none)"}\nRollback: ${rel.rollback_mode}\nPublished ${fmtDateTime(rel.created_at)}`}>
                          <span className="font-medium text-ink">{rel.version}</span>
                          <span className="text-faint">· {rel.platform} · {rel.rollback_mode === "none" ? "no rollback" : `rollback: ${rel.rollback_mode}`}</span>
                          <span className="font-mono text-[9px] text-faint">{rel.sha256.slice(0, 10)}…</span>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="mt-1.5 text-[9.5px] text-faint">No release yet — upload the vendor installer in Patch cache, then publish a release.</div>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {app.releases.length > 0 && (
                    <span title={`Latest release ${relTime(app.releases[0].created_at)}`}>
                      <CheckCircle2 className="h-3.5 w-3.5 text-accent" />
                    </span>
                  )}
                  {canWrite && (
                    <button className="btn h-7" onClick={() => openRelease(app)}>
                      <Plus className="h-3 w-3" /> Release
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Modal
        open={releaseOpen}
        onClose={() => { if (busy === null) setReleaseOpen(false); }}
        title="Publish app release"
        subtitle="Bind a cached, checksum-verified installer to a catalogue app with its silent recipe"
        footer={
          <>
            <button className="btn" onClick={() => setReleaseOpen(false)} disabled={busy !== null}>Cancel</button>
            <button className="btn-primary" onClick={() => void submitRelease()} disabled={busy !== null}>
              {busy === "release" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
              Publish release
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor="rel-app">App</label>
              <select id="rel-app" className="input mt-1" value={form.app_key} onChange={(e) => {
                const app = apps.find((item) => item.app_key === e.target.value);
                setForm({ ...form, app_key: e.target.value, platform: app?.platforms[0] ?? form.platform });
              }}>
                {apps.map((app) => <option key={app.app_key} value={app.app_key}>{app.name} ({app.app_key})</option>)}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="rel-platform">Platform</label>
              <select id="rel-platform" className="input mt-1" value={form.platform} onChange={(e) => setForm({ ...form, platform: e.target.value, cache_id: "" })}>
                <option value="windows">windows</option>
                <option value="linux">linux</option>
                <option value="macos">macos</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="rel-version">Version</label>
              <input id="rel-version" className="input mt-1 font-mono text-[11px]" placeholder="1.2.3" value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} />
            </div>
            <div>
              <label className="label" htmlFor="rel-rollback">Rollback mode</label>
              <select id="rel-rollback" className="input mt-1" value={form.rollback_mode} onChange={(e) => setForm({ ...form, rollback_mode: e.target.value })}>
                <option value="none">none (no automated rollback)</option>
                <option value="script">script (run artifact with "rollback")</option>
                <option value="msi">msi (msiexec /x artifact)</option>
              </select>
            </div>
          </div>
          <div>
            <label className="label" htmlFor="rel-cache">Cached artifact</label>
            <select id="rel-cache" className="input mt-1 font-mono text-[10.5px]" value={form.cache_id} onChange={(e) => setForm({ ...form, cache_id: e.target.value })}>
              <option value="">Select a cached installer…</option>
              {cachedArtifacts.map((item) => (
                <option key={item.id} value={item.id}>{item.package_name} {item.version} · {item.os_type} · {item.minio_object_key.split("/").pop()}</option>
              ))}
            </select>
            <p className="mt-1 text-[9.5px] leading-relaxed text-muted">
              Need an installer here? Upload it in <span className="text-soft">Patch cache → Upload binary</span>; the server computes SHA-256.{" "}
              {selectedCache && <>Selected checksum: <span className="font-mono">{selectedCache.sha256_hash.slice(0, 16)}…</span></>}
            </p>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor="rel-silent">Silent install args</label>
              <input id="rel-silent" className="input mt-1 font-mono text-[11px]" placeholder="/S or /quiet /norestart" value={form.silent_args} onChange={(e) => setForm({ ...form, silent_args: e.target.value })} />
            </div>
            <div>
              <label className="label" htmlFor="rel-uninstall">Rollback / uninstall args</label>
              <input id="rel-uninstall" className="input mt-1 font-mono text-[11px]" placeholder="optional extra args" value={form.uninstall_args} onChange={(e) => setForm({ ...form, uninstall_args: e.target.value })} />
            </div>
          </div>
          <div className="rounded-lg border border-line bg-raised/30 px-3 py-2 text-[10px] leading-relaxed text-muted">
            Supported recipes: Linux <span className="font-mono">.sh</span> (executes <span className="font-mono">artifact [silent_args]</span>, rollback mode <span className="font-mono">script</span> runs <span className="font-mono">artifact rollback [uninstall_args]</span>), Linux <span className="font-mono">.deb/.rpm/.apk</span> (install only), Windows <span className="font-mono">.msi</span> (silent install and rollback mode <span className="font-mono">msi</span>), Windows <span className="font-mono">.ps1/.exe</span> (install only), macOS <span className="font-mono">.pkg/.sh</span> (install only except script recipes). Raising a release immediately evaluates endpoints and creates pending patches for installed copies with a different version.
          </div>
        </div>
      </Modal>
    </>
  );
}
