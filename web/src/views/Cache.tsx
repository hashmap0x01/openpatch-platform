import { useMemo, useRef, useState } from "react";
import {
  Boxes,
  CheckCircle2,
  CloudDownload,
  CloudUpload,
  Database,
  Download,
  FileArchive,
  HardDrive,
  Loader2,
  Package,
  RefreshCw,
  SearchX,
  ShieldCheck,
  Upload,
  Zap,
} from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { downloadWithToken, exportBundle, importBundle, syncFeeds, uploadPatchCache } from "@/lib/api";
import {
  bytes,
  compact,
  fmtDateTime,
  humanStatus,
  pct,
  relTime,
  shortHash,
  statusTone,
} from "@/lib/format";
import type { PatchCacheItem } from "@/lib/types";
import {
  Badge,
  Card,
  EmptyState,
  Gauge,
  Modal,
  ProgressBar,
  SearchBox,
  toneBg,
} from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const CAPACITY = 536_870_912_000;

export function Cache() {
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { cache, bundles, feeds } = fleet.snapshot;
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("all");
  const [uploadOpen, setUploadOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const used = fleet.snapshot.totals.cache_bytes || cache.reduce((sum, item) => sum + item.file_size_bytes, 0);
  const usedPct = Math.min(100, (used / CAPACITY) * 100);

  const byOs = useMemo(() => {
    const map: Record<string, number> = { windows: 0, linux: 0, macos: 0 };
    cache.forEach((item) => {
      const key = item.os_type === "darwin" ? "macos" : item.os_type;
      if (key in map) map[key] += item.file_size_bytes;
    });
    return map;
  }, [cache]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return cache.filter((item) => {
      if (q && !`${item.package_name} ${item.version} ${item.advisory_or_kb_id} ${item.os_type}`.toLowerCase().includes(q)) return false;
      if (status !== "all" && item.download_status !== status) return false;
      return true;
    });
  }, [cache, search, status]);

  const sync = async () => {
    if (!fleet.isLive) {
      toast.push("Sample sync", "The sample cache did not change. Connect a server to sync upstream.", "info");
      return;
    }
    setBusy("sync");
    try {
      await syncFeeds();
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Upstream sync started", "The server is fetching approved catalogs and binaries.", "success");
    } catch (error) {
      toast.push("Sync failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const exportNow = async () => {
    if (!fleet.isLive) {
      toast.push("Sample export", "No bundle was written. Connect a server to create a signed air-gap bundle.", "info");
      return;
    }
    setBusy("export");
    try {
      const bundle = await exportBundle();
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Bundle exported", `${bundle.filename} · ${bytes(bundle.size_bytes)}`, "success");
    } catch (error) {
      toast.push("Export failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const doImport = async (file: File) => {
    if (!fleet.isLive) {
      toast.push("Sample import", `${file.name} was not read. Connect a server to verify and import a bundle.`, "info");
      return;
    }
    setImporting(true);
    try {
      await importBundle(file);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Bundle imported", "Signature and member hashes were verified by the server.", "success");
    } catch (error) {
      toast.push("Import rejected", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setImporting(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  const download = async (item: PatchCacheItem) => {
    if (!fleet.isLive) {
      toast.push("Sample download", "No binary is stored for sample rows.", "info");
      return;
    }
    try {
      await downloadWithToken(
        `${fleet.base}/api/v1/patch-cache/${encodeURIComponent(item.id)}/download`,
        `${item.package_name}-${item.version}.bin`,
      );
    } catch (error) {
      toast.push("Download failed", error instanceof Error ? error.message : String(error), "error");
    }
  };

  return (
    <>
      <PageHeader
        title="Patch cache"
        subtitle="Checksum-verified binaries held locally and air-gap transfers"
        badges={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "LIVE" : "SAMPLE"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={sync} disabled={busy === "sync"}>
              {busy === "sync" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
              Sync upstream
            </button>
            <button className="btn-primary" onClick={() => setUploadOpen(true)}>
              <Upload className="h-3.5 w-3.5" /> Upload binary
            </button>
          </>
        }
      />
      <SampleBanner />

      <div className="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card className="xl:col-span-5" title="Local storage" subtitle="Binaries are served from this server, never a vendor cloud">
          <div className="flex flex-wrap items-center gap-5">
            <Gauge value={usedPct} label="used" tone={usedPct > 85 ? "amber" : "accent"} caption={`${bytes(used)} of ${bytes(CAPACITY)}`} />
            <div className="min-w-[180px] flex-1 space-y-2">
              {(
                [
                  ["windows", "Windows", "bg-blue"],
                  ["linux", "Linux", "bg-amber"],
                  ["macos", "macOS", "bg-violet"],
                ] as const
              ).map(([key, label, color]) => (
                <div key={key}>
                  <div className="flex items-center justify-between text-[10.5px]">
                    <span className="text-soft">{label}</span>
                    <span className="text-muted tabular">{bytes(byOs[key])}</span>
                  </div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-softline">
                    <div
                      className={`h-full rounded-full ${color}`}
                      style={{ width: `${used ? Math.max(2, (byOs[key] / used) * 100) : 0}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div className="mt-2 text-[9.5px] leading-relaxed text-faint">
            The platform split covers the listed cache rows; the gauge uses the server's full cache total.
          </div>
          <div className="mt-3 grid grid-cols-3 gap-2 border-t border-softline pt-3 text-center">
            <div>
              <div className="text-[16px] font-semibold text-ink tabular">{cache.length}</div>
              <div className="text-[9.5px] text-muted">binaries</div>
            </div>
            <div>
              <div className="text-[16px] font-semibold text-accent tabular">{cache.filter((c) => c.download_status === "cached").length}</div>
              <div className="text-[9.5px] text-muted">ready</div>
            </div>
            <div>
              <div className="text-[16px] font-semibold text-amber tabular">{cache.filter((c) => c.download_status === "downloading").length}</div>
              <div className="text-[9.5px] text-muted">in flight</div>
            </div>
          </div>
        </Card>

        <Card className="xl:col-span-7" title="Air-gapped transfer" subtitle="Move catalogs and approved binaries to an isolated site on removable media">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-softline bg-raised/30 p-3">
              <div className="flex items-center gap-2">
                <CloudDownload className="h-4 w-4 text-accent" />
                <span className="text-[12px] font-semibold text-ink">Export a signed bundle</span>
              </div>
              <p className="mt-1 text-[10.5px] leading-relaxed text-muted">
                Includes the offline scan catalog, CVE feeds and approved binaries. The manifest is signed
                by the server CA so the isolated site detects tampering.
              </p>
              <button className="btn-primary mt-2 h-8 w-full" onClick={exportNow} disabled={busy === "export"}>
                {busy === "export" ? <Loader2 className="h-3 w-3 animate-spin" /> : <FileArchive className="h-3 w-3" />}
                Export bundle
              </button>
            </div>
            <div className="rounded-xl border border-softline bg-raised/30 p-3">
              <div className="flex items-center gap-2">
                <CloudUpload className="h-4 w-4 text-blue" />
                <span className="text-[12px] font-semibold text-ink">Import on the isolated server</span>
              </div>
              <p className="mt-1 text-[10.5px] leading-relaxed text-muted">
                Signature and every member hash are checked before a file is written. A tampered archive is
                rejected before import.
              </p>
              <input
                ref={fileRef}
                type="file"
                accept=".zst,.tar,.tar.zst,.bundle"
                className="hidden"
                onChange={(event) => {
                  const file = event.target.files?.[0];
                  if (file) doImport(file);
                }}
              />
              <button className="btn mt-2 h-8 w-full" onClick={() => fileRef.current?.click()} disabled={importing}>
                {importing ? <Loader2 className="h-3 w-3 animate-spin" /> : <Upload className="h-3 w-3" />}
                Choose bundle
              </button>
            </div>
          </div>
          <div className="mt-3 overflow-hidden rounded-xl border border-softline">
            <table className="w-full">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-3 py-2">Bundle</th>
                  <th className="table-head px-3 py-2">Direction</th>
                  <th className="table-head px-3 py-2">Size</th>
                  <th className="table-head px-3 py-2">Result</th>
                </tr>
              </thead>
              <tbody>
                {bundles.slice(0, 4).map((bundle) => (
                  <tr key={bundle.id} className="border-b border-softline last:border-0">
                    <td className="px-3 py-2">
                      <div className="max-w-[240px] truncate font-mono text-[10px] text-soft">{bundle.filename}</div>
                      <div className="text-[9px] text-faint">{relTime(bundle.created_at)} · {bundle.file_count} files</div>
                    </td>
                    <td className="px-3 py-2">
                      <Badge tone={bundle.direction === "export" ? "blue" : "violet"}>{bundle.direction}</Badge>
                    </td>
                    <td className="px-3 py-2 text-[10.5px] text-muted tabular">{bytes(bundle.size_bytes)}</td>
                    <td className="px-3 py-2">
                      <Badge tone={statusTone(bundle.status)} dot>{humanStatus(bundle.status)}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {bundles.length === 0 && <div className="px-3 py-5 text-center text-[11px] text-muted">No bundle transfers yet.</div>}
          </div>
        </Card>
      </div>

      <div className="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card className="xl:col-span-9" title="Cached binaries" subtitle="LRU eviction starts at 90% of the configured cache size" bodyClass="p-0"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <SearchBox value={search} onChange={setSearch} placeholder="Search package or KB" className="w-48" />
              <select className="input h-8 w-auto text-[11px]" value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Filter cache status">
                <option value="all">All states</option>
                <option value="cached">Cached</option>
                <option value="downloading">Downloading</option>
                <option value="failed">Failed</option>
                <option value="queued">Queued</option>
              </select>
            </div>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px]">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-4 py-2.5">Package</th>
                  <th className="table-head px-4 py-2.5">OS</th>
                  <th className="table-head px-4 py-2.5">Version</th>
                  <th className="table-head px-4 py-2.5">Advisory</th>
                  <th className="table-head px-4 py-2.5">Size</th>
                  <th className="table-head px-4 py-2.5">State</th>
                  <th className="table-head px-4 py-2.5">Last used</th>
                  <th className="table-head px-4 py-2.5"></th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => (
                  <tr key={item.id} className="border-b border-softline last:border-0 hover:bg-raised/30">
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <Package className="h-3.5 w-3.5 text-muted" />
                        <div className="min-w-0">
                          <div className="max-w-[230px] truncate text-[11.5px] font-medium text-ink">{item.package_name}</div>
                          <div className="font-mono text-[9px] text-faint">{shortHash(item.sha256_hash, 10, 4)}</div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone={item.os_type === "windows" ? "blue" : item.os_type === "macos" ? "violet" : "amber"}>
                        {item.os_type}
                      </Badge>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10px] text-soft">{item.version}</td>
                    <td className="px-4 py-2.5 text-[10.5px] text-muted">{item.advisory_or_kb_id || "—"}</td>
                    <td className="px-4 py-2.5 text-[10.5px] text-soft tabular">{bytes(item.file_size_bytes)}</td>
                    <td className="px-4 py-2.5">
                      <Badge tone={statusTone(item.download_status)} dot>{humanStatus(item.download_status)}</Badge>
                    </td>
                    <td className="px-4 py-2.5 text-[10.5px] text-muted">
                      {relTime(item.last_accessed_at ?? item.cached_at)}
                    </td>
                    <td className="px-4 py-2.5">
                      <button
                        className="btn-ghost"
                        title="Download binary"
                        onClick={() => download(item)}
                        disabled={item.download_status !== "cached"}
                      >
                        <Download className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {filtered.length === 0 && (
            <div className="p-4">
              <EmptyState icon={<SearchX className="h-4 w-4" />} title="No cached binaries match" body="Approve a patch and let the server fetch it, or upload a binary by hand." />
            </div>
          )}
        </Card>

        <Card className="xl:col-span-3" title="Upstream feeds" subtitle="Server-side sync only" bodyClass="p-0">
          <div className="divide-y divide-softline">
            {feeds.map((feed) => (
              <div key={feed.feed} className="px-4 py-3">
                <div className="flex items-center gap-2">
                  <span className={`h-1.5 w-1.5 rounded-full ${feed.status === "ok" ? "bg-accent" : feed.status === "failed" ? "bg-danger" : "bg-amber"}`} />
                  <span className="text-[11.5px] font-medium text-soft">{feed.feed}</span>
                  <span className="ml-auto text-[9.5px] text-muted">{compact(feed.records)}</span>
                </div>
                <div className="mt-1 text-[9.5px] text-faint">
                  {feed.last_success_at ? `Last success ${relTime(feed.last_success_at)}` : "Never synced"}
                </div>
                {feed.error && <div className="mt-1 text-[9.5px] text-danger">{feed.error}</div>}
              </div>
            ))}
            {feeds.length === 0 && <div className="px-4 py-6 text-center text-[11px] text-muted">No feeds configured.</div>}
          </div>
          <div className="border-t border-softline p-3">
            <button className="btn w-full" onClick={sync} disabled={busy === "sync"}>
              <Zap className="h-3.5 w-3.5" /> Sync all feeds
            </button>
          </div>
        </Card>
      </div>

      <div className="panel flex flex-wrap items-center gap-4 p-3 text-[10px] text-muted">
        <span className="inline-flex items-center gap-1.5"><ShieldCheck className="h-3.5 w-3.5 text-accent" /> SHA-256 verified on download and upload</span>
        <span className="inline-flex items-center gap-1.5"><Database className="h-3.5 w-3.5 text-blue" /> Stored locally, served over LAN</span>
        <span className="inline-flex items-center gap-1.5"><HardDrive className="h-3.5 w-3.5 text-violet" /> LRU eviction above the threshold</span>
        <span className="ml-auto">Capacity {pct(usedPct, 0)}</span>
      </div>

      <UploadModal
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onDone={() => {
          setUploadOpen(false);
          queryClient.invalidateQueries({ queryKey: ["fleet"] });
        }}
      />
    </>
  );
}

function UploadModal({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const fleet = useFleet();
  const toast = useToast();
  const [file, setFile] = useState<File | null>(null);
  const [osType, setOsType] = useState("windows");
  const [packageName, setPackageName] = useState("");
  const [version, setVersion] = useState("");
  const [advisory, setAdvisory] = useState("");
  const [sha, setSha] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!file || !packageName || !version) {
      toast.push("Missing fields", "Choose a file, then fill in package name and version.", "error");
      return;
    }
    if (!fleet.isLive) {
      toast.push("Sample upload", "The file was not uploaded. Sample mode never writes to a server.", "info");
      onClose();
      return;
    }
    setBusy(true);
    try {
      await uploadPatchCache({ file, osType, packageName, version, advisory, sha256: sha });
      toast.push("Binary cached", `${packageName} ${version} is now served from this server.`, "success");
      onDone();
    } catch (error) {
      toast.push("Upload failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Upload a patch binary"
      subtitle="For a vendor file that is not in an upstream catalog. It is hashed and stored locally."
      footer={
        <>
          <button className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button className="btn-primary" onClick={submit} disabled={busy}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CloudUpload className="h-3.5 w-3.5" />}
            Store binary
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <label className="label" htmlFor="upload-file">Binary file</label>
          <input
            id="upload-file"
            type="file"
            className="mt-1 block w-full text-[11px] text-soft file:mr-3 file:rounded-md file:border file:border-line file:bg-raised file:px-3 file:py-1.5 file:text-[11px] file:text-soft"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="label" htmlFor="upload-os">Operating system</label>
            <select id="upload-os" className="input mt-1" value={osType} onChange={(event) => setOsType(event.target.value)}>
              <option value="windows">Windows</option>
              <option value="linux">Linux</option>
              <option value="macos">macOS</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="upload-version">Version</label>
            <input id="upload-version" className="input mt-1" value={version} onChange={(event) => setVersion(event.target.value)} placeholder="1.2.3" />
          </div>
        </div>
        <div>
          <label className="label" htmlFor="upload-name">Package name</label>
          <input id="upload-name" className="input mt-1" value={packageName} onChange={(event) => setPackageName(event.target.value)} placeholder="Cumulative Update" />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="label" htmlFor="upload-advisory">KB or advisory</label>
            <input id="upload-advisory" className="input mt-1" value={advisory} onChange={(event) => setAdvisory(event.target.value)} placeholder="KB000000" />
          </div>
          <div>
            <label className="label" htmlFor="upload-sha">SHA-256 (optional)</label>
            <input id="upload-sha" className="input mt-1 font-mono text-[10.5px]" value={sha} onChange={(event) => setSha(event.target.value)} placeholder="verified if supplied" />
          </div>
        </div>
      </div>
    </Modal>
  );
}
