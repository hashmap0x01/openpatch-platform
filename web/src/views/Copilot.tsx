import { useEffect, useMemo, useState } from "react";
import {
  Bot,
  CheckCircle2,
  ChevronRight,
  Cpu,
  KeyRound,
  Loader2,
  Lock,
  MessageSquare,
  RefreshCw,
  Send,
  Settings2,
  ShieldCheck,
  Sparkles,
  Terminal,
  TriangleAlert,
  Wand2,
  Zap,
} from "lucide-react";
import { useFleet } from "@/lib/fleet";
import { askCopilot, getAISettings, listAIModels, saveAISettings, testAI } from "@/lib/api";
import { pct } from "@/lib/format";
import type { AISettings } from "@/lib/types";
import { Badge, Card, ProgressBar, Toggle } from "@/components/ui";
import { PageHeader } from "@/components/Layout";
import { useToast } from "@/components/Toast";

interface Message {
  id: number;
  role: "assistant" | "user";
  text: string;
  meta?: string;
  note?: string;
}

type Mode = "chat" | "fleet" | "node" | "root_cause" | "recipe";

const PROMPTS: Array<{ title: string; text: string; icon: typeof ShieldCheck; mode: Mode }> = [
  {
    title: "Fleet risk brief",
    text: "Rank the fleet this week by CISA KEV, EPSS and patch ring. What should I patch first?",
    icon: ShieldCheck,
    mode: "fleet",
  },
  {
    title: "Silent install recipe",
    text: "Write a silent install and uninstall recipe for a generic MSI, with a detection command.",
    icon: Terminal,
    mode: "recipe",
  },
  {
    title: "Failed patch root cause",
    text: "A Windows cumulative update failed with exit code 1603. What should I check?",
    icon: TriangleAlert,
    mode: "root_cause",
  },
];

const INITIAL_MESSAGE: Message = {
  id: 1,
  role: "assistant",
  meta: "server-side",
  text: "I work from the fleet snapshot on your server. Ask for a risk brief, a silent-install recipe, or a root-cause read on a failed patch. With a saved model I use it; without one I return the built-in deterministic analysis, so the button always answers.",
};


export function Copilot() {
  const fleet = useFleet();
  const toast = useToast();
  const [messages, setMessages] = useState<Message[]>([INITIAL_MESSAGE]);
  const [input, setInput] = useState("");
  const [thinking, setThinking] = useState(false);

  const [settings, setSettings] = useState<AISettings | null>(null);
  const [loadingSettings, setLoadingSettings] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [loadingModels, setLoadingModels] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [modelPage, setModelPage] = useState(0);
  const MODEL_PAGE_SIZE = 10;
  const [enabled, setEnabled] = useState(true);
  const [endpoint, setEndpoint] = useState("http://localhost:11434/v1");
  const [model, setModel] = useState("llama3.2");
  const [apiKey, setApiKey] = useState("");
  const [clearKey, setClearKey] = useState(false);

  const [brief, setBrief] = useState<{ text: string; source: string; note?: string } | null>(null);
  const [briefBusy, setBriefBusy] = useState(false);
  const [stderr, setStderr] = useState("Installer returned 1603: a reboot was required before this update could apply.");
  const [rootCause, setRootCause] = useState<{ text: string; source: string; note?: string } | null>(null);
  const [rootBusy, setRootBusy] = useState(false);
  const [recipeName, setRecipeName] = useState("7-Zip");
  const [recipeOS, setRecipeOS] = useState("windows");
  const [recipeInstaller, setRecipeInstaller] = useState("msi");
  const [recipe, setRecipe] = useState<{ text: string; source: string; note?: string } | null>(null);
  const [recipeBusy, setRecipeBusy] = useState(false);

  const context = useMemo(() => {
    const { nodes, totals, rings } = fleet.snapshot;
    const kev = fleet.snapshot.vulnerabilities.filter((vuln) => vuln.is_cisa_kev);
    return { nodes, totals, rings, kev };
  }, [fleet.snapshot]);

  const loadSettings = async () => {
    if (!fleet.isLive) return;
    setLoadingSettings(true);
    try {
      const result = await getAISettings();
      setSettings(result.settings);
      setEnabled(result.settings.enabled);
      if (result.settings.base_url) setEndpoint(result.settings.base_url);
      if (result.settings.model) setModel(result.settings.model);
    } catch (error) {
      toast.push("Could not read AI settings", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setLoadingSettings(false);
    }
  };

  useEffect(() => {
    if (fleet.isLive) void loadSettings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fleet.isLive, fleet.lastUpdated]);

  const ask = async (prompt: string, mode: Mode) => {
    const history = messages
      .filter((message) => message.role === "user" || message.role === "assistant")
      .slice(-8)
      .map((message) => ({ role: message.role, content: message.text }));
    const result = await askCopilot({
      prompt,
      mode,
      history,
      app_name: recipeName,
      app_os: recipeOS,
      installer: recipeInstaller,
    });
    return { text: result.answer, source: result.source, note: result.context_note };
  };

  const send = async (text: string, mode: Mode = "chat") => {
    const prompt = text.trim();
    if (!prompt) return;
    const user: Message = { id: Date.now(), role: "user", text: prompt };
    setMessages((prev) => [...prev, user]);
    setInput("");
    setThinking(true);
    try {
      const result = await ask(prompt, mode);
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "assistant",
          text: result.text,
          meta: result.source === "model" ? `live model · ${settings?.model || model}` : "server-side local analysis",
          note: result.note,
        },
      ]);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      toast.push("Copilot could not answer", message, "error");
      setMessages((prev) => [
        ...prev,
        { id: Date.now() + 1, role: "assistant", text: `The request failed: ${message}`, meta: "error" },
      ]);
    } finally {
      setThinking(false);
    }
  };

  const runFleetBrief = async () => {
    setBriefBusy(true);
    try {
      const result = await ask("Write a fleet risk brief. What should I patch first?", "fleet");
      setBrief(result);
    } catch (error) {
      toast.push("Brief failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBriefBusy(false);
    }
  };

  const runRootCause = async () => {
    setRootBusy(true);
    try {
      const result = await ask(stderr, "root_cause");
      setRootCause(result);
    } catch (error) {
      toast.push("Analysis failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setRootBusy(false);
    }
  };

  const runRecipe = async () => {
    setRecipeBusy(true);
    try {
      const result = await ask(`Write a silent ${recipeInstaller} recipe for ${recipeName} on ${recipeOS}.`, "recipe");
      setRecipe(result);
    } catch (error) {
      toast.push("Recipe failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setRecipeBusy(false);
    }
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await saveAISettings({
        enabled,
        base_url: endpoint,
        model,
        api_key: apiKey,
        clear_api_key: clearKey,
      });
      setSettings(result.settings);
      setApiKey("");
      setClearKey(false);
      toast.push(
        "AI settings saved",
        result.settings.api_key_set
          ? "The API key is sealed on the server and never returned to this page."
          : "No API key is stored; local or unauthenticated endpoints work without one.",
        "success",
      );
    } catch (error) {
      toast.push("Save failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setSaving(false);
    }
  };

  const test = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testAI({
        base_url: endpoint || undefined,
        model: model || undefined,
        api_key: apiKey || undefined,
      });
      const detail = `${result.model} answered in ${result.latency_ms} ms: ${result.response.slice(0, 120)}`;
      setTestResult({ ok: true, text: detail });
      toast.push("Model endpoint answered", detail, "success");
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      setTestResult({ ok: false, text: detail });
      toast.push("Model endpoint failed", detail, "error");
    } finally {
      setTesting(false);
    }
  };

  const discoverModels = async () => {
    setLoadingModels(true);
    try {
      const result = await listAIModels({
        base_url: endpoint || undefined,
        model: model || undefined,
        api_key: apiKey || undefined,
      });
      const list = result.models ?? [];
      setModels(list);
      setModelPage(0);
      if (list.length && !list.includes(model)) setModel(list[0]);
      toast.push("Models listed", `${result.total} model(s) reported by the endpoint.`, "success");
    } catch (error) {
      toast.push("Could not list models", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setLoadingModels(false);
    }
  };

  const source = settings?.source ?? "disabled";
  const configured = Boolean(settings?.enabled && settings?.base_url && settings?.model);
  const liveModel = fleet.isLive && configured;

  return (
    <>
      <PageHeader
        title="AI copilot"
        subtitle="Optional local model assistance for triage and recipes"
        badges={
          <Badge tone={liveModel ? "accent" : "violet"} dot>
            {liveModel ? "MODEL CONNECTED" : "LOCAL ANALYSIS"}
          </Badge>
        }
        actions={
          <button
            className="btn"
            onClick={() => {
              setMessages([INITIAL_MESSAGE]);
              setBrief(null);
              setRootCause(null);
              setRecipe(null);
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" /> New chat
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <div className="space-y-3 xl:col-span-4">
          <Card
            title="Model endpoint"
            subtitle="OpenAI-compatible; Ollama, vLLM, LocalAI or a hosted gateway"
            action={
              settings ? (
                <Badge tone={configured ? "accent" : "neutral"} dot>
                  {configured ? "configured" : "not configured"}
                </Badge>
              ) : undefined
            }
          >
            <div className="space-y-3">
              <Toggle
                checked={enabled}
                onChange={setEnabled}
                label="Copilot enabled"
                description="When off, the server never calls a model and uses local analysis only."
              />
              <div>
                <label className="label" htmlFor="ai-endpoint">
                  Base URL
                </label>
                <input
                  id="ai-endpoint"
                  className="input mt-1 font-mono text-[10.5px]"
                  value={endpoint}
                  onChange={(event) => setEndpoint(event.target.value)}
                  placeholder="http://localhost:11434/v1"
                />
                <p className="mt-1 text-[9.5px] leading-relaxed text-muted">
                  The server appends <span className="font-mono">/v1/chat/completions</span>; a base ending in
                  <span className="font-mono"> /v1</span> is accepted too.
                </p>
              </div>
              <div>
                <div className="flex items-center justify-between">
                  <label className="label" htmlFor="ai-model">
                    Model
                  </label>
                  <button
                    className="btn-ghost h-5 px-1 text-[9.5px]"
                    onClick={discoverModels}
                    disabled={loadingModels || !endpoint.trim() || !model.trim()}
                    type="button"
                  >
                    {loadingModels ? <Loader2 className="h-3 w-3 animate-spin" /> : <Settings2 className="h-3 w-3" />}
                    List models
                  </button>
                </div>
                <input
                  id="ai-model"
                  className="input mt-1"
                  value={model}
                  onChange={(event) => setModel(event.target.value)}
                  placeholder="llama3.2"
                />
                {models.length > 0 && (
                  <div className="mt-2 rounded-lg border border-line bg-raised/30 p-2">
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <span className="text-[9.5px] text-muted">{models.length} models · page {modelPage + 1} / {Math.max(1, Math.ceil(models.length / MODEL_PAGE_SIZE))}</span>
                      <div className="flex items-center gap-1">
                        <button type="button" className="btn h-6 px-2 text-[9.5px]" disabled={modelPage === 0} onClick={() => setModelPage((p) => Math.max(0, p - 1))}>Prev</button>
                        <button type="button" className="btn h-6 px-2 text-[9.5px]" disabled={(modelPage + 1) * MODEL_PAGE_SIZE >= models.length} onClick={() => setModelPage((p) => p + 1)}>Next</button>
                      </div>
                    </div>
                    <div className="max-h-56 space-y-1 overflow-auto pr-1">
                      {models.slice(modelPage * MODEL_PAGE_SIZE, modelPage * MODEL_PAGE_SIZE + MODEL_PAGE_SIZE).map((name) => (
                        <button
                          key={name}
                          type="button"
                          className={`flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-[10px] font-mono ${model === name ? "bg-accent/15 text-accent" : "text-soft hover:bg-raised"}`}
                          onClick={() => setModel(name)}
                        >
                          <span className="truncate">{name}</span>
                          {model === name ? <CheckCircle2 className="h-3 w-3 shrink-0" /> : null}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>
              <div>
                <label className="label" htmlFor="ai-key">
                  API key
                </label>
                <div className="relative mt-1">
                  <KeyRound className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
                  <input
                    id="ai-key"
                    className="input pl-8 font-mono text-[10.5px]"
                    type="password"
                    autoComplete="new-password"
                    value={apiKey}
                    onChange={(event) => {
                      setApiKey(event.target.value);
                      if (event.target.value) setClearKey(false);
                    }}
                    placeholder={
                      settings?.api_key_set
                        ? "Saved — leave blank to keep it"
                        : "sk-… for hosted, blank for Ollama"
                    }
                  />
                </div>
                <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[9.5px] text-muted">
                  <span>
                    {settings?.api_key_set
                      ? "Stored encrypted with AES-256-GCM; only the server can read it."
                      : "Blank is fine for an unauthenticated Ollama; hosted gateways usually need a key."}
                  </span>
                  {settings?.api_key_set && (
                    <button
                      type="button"
                      className={`btn-ghost h-5 px-1 text-[9.5px] ${clearKey ? "text-danger" : ""}`}
                      onClick={() => {
                        setClearKey((value) => !value);
                        if (!clearKey) setApiKey("");
                      }}
                    >
                      {clearKey ? "Key will be removed" : "Remove saved key"}
                    </button>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button className="btn-primary h-8" onClick={save} disabled={saving}>
                  {saving ? <Loader2 className="h-3 w-3 animate-spin" /> : <CheckCircle2 className="h-3 w-3" />}
                  Save settings
                </button>
                <button
                  className="btn h-8"
                  onClick={test}
                  disabled={testing || (!endpoint.trim() && !settings?.base_url) || (!model.trim() && !settings?.model)}
                >
                  {testing ? <Loader2 className="h-3 w-3 animate-spin" /> : <Zap className="h-3 w-3" />}
                  Test connection
                </button>
                {loadingSettings && <Loader2 className="h-3 w-3 animate-spin text-muted" />}
              </div>
              {testResult && (
                <div
                  className={`rounded-lg border px-3 py-2 text-[10px] leading-relaxed ${
                    testResult.ok
                      ? "border-accent/30 bg-accent/[0.06] text-accent"
                      : "border-danger/30 bg-danger/[0.06] text-danger"
                  }`}
                >
                  <span className="font-semibold">{testResult.ok ? "Connected. " : "Not connected. "}</span>
                  {testResult.text}
                </div>
              )}
              <div className="flex flex-wrap items-center gap-1.5 text-[9.5px] text-muted">
                <span className="rounded bg-raised px-1.5 py-0.5 font-mono">{source}</span>
                <span>settings source</span>
                {settings?.updated_by && <span>· last edited by {settings.updated_by}</span>}
              </div>
              <div className="flex items-start gap-2 rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
                <Lock className="mt-0.5 h-3 w-3 shrink-0 text-accent" />
                Prompts and fleet fields stay on your server. Nothing is sent to a hosted vendor unless you point
                the URL at one. The key is written once and never returned by the API.
              </div>
            </div>
          </Card>

          <Card title="Prompt library" subtitle="Start with a focused question">
            <div className="space-y-2">
              {PROMPTS.map((prompt) => (
                <button
                  key={prompt.title}
                  className="flex w-full items-start gap-2.5 rounded-lg border border-softline bg-raised/30 p-3 text-left transition hover:border-faint/50 hover:bg-raised"
                  onClick={() => send(prompt.text, prompt.mode)}
                >
                  <prompt.icon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-violet" />
                  <span className="min-w-0">
                    <span className="block text-[11.5px] font-medium text-ink">{prompt.title}</span>
                    <span className="mt-0.5 block text-[10px] leading-relaxed text-muted">{prompt.text}</span>
                  </span>
                  <ChevronRight className="ml-auto mt-0.5 h-3 w-3 shrink-0 text-faint" />
                </button>
              ))}
            </div>
          </Card>

          <Card title="What it can see" subtitle="Server-side correlation, not a data upload">
            <div className="space-y-2">
              {[
                ["Fleet", `${context.nodes.length} endpoints`],
                ["Exposure", `${context.totals.open_vulnerabilities} open findings`],
                ["Known exploited", `${context.totals.kev_vulnerabilities} CISA KEV`],
                ["Patch rings", `${context.rings.length} rings`],
                ["Model", liveModel ? `${settings?.model} on your network` : "local analysis only"],
              ].map(([label, value]) => (
                <div key={label} className="flex items-center justify-between text-[10.5px]">
                  <span className="text-muted">{label}</span>
                  <span className="text-soft">{value}</span>
                </div>
              ))}
            </div>
          </Card>
        </div>

        <Card
          className="xl:col-span-8"
          title={
            <span className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-violet" /> Copilot session
              <Badge tone={liveModel ? "accent" : "violet"}>{liveModel ? "LIVE MODEL" : "LOCAL ANALYSIS"}</Badge>
            </span>
          }
          subtitle={
            liveModel
              ? "Answers come from the configured model using the server's fleet context. Every call is audited."
              : "No model is configured, so answers come from the server's deterministic local analysis."
          }
          bodyClass="p-0"
          action={<Badge tone="accent" dot>live data</Badge>}
        >
          <div className="flex h-[520px] flex-col">
            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
              {messages.map((message) => (
                <div key={message.id} className={`flex gap-2.5 ${message.role === "user" ? "flex-row-reverse" : ""}`}>
                  <div
                    className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${
                      message.role === "assistant" ? "bg-violet/15 text-violet" : "bg-accent/15 text-accent"
                    }`}
                  >
                    {message.role === "assistant" ? <Bot className="h-4 w-4" /> : <MessageSquare className="h-3.5 w-3.5" />}
                  </div>
                  <div className={`max-w-[85%] ${message.role === "user" ? "text-right" : ""}`}>
                    <div
                      className={`whitespace-pre-wrap rounded-xl border px-3 py-2.5 text-left text-[11.5px] leading-relaxed ${
                        message.role === "assistant"
                          ? "border-softline bg-raised/40 text-soft"
                          : "border-accent/20 bg-accent/[0.06] text-ink"
                      }`}
                    >
                      {message.text}
                    </div>
                    {message.meta && (
                      <div className="mt-1 text-[9px] uppercase tracking-wider text-faint">{message.meta}</div>
                    )}
                    {message.note && (
                      <div className="mt-1.5 rounded-lg border border-amber/20 bg-amber/[0.04] px-2.5 py-1.5 text-[9.5px] leading-relaxed text-amber">
                        {message.note}
                      </div>
                    )}
                  </div>
                </div>
              ))}
              {thinking && (
                <div className="flex items-center gap-2 text-[10.5px] text-muted">
                  <Loader2 className="h-3 w-3 animate-spin" /> Reading the fleet snapshot…
                </div>
              )}
            </div>
            <div className="border-t border-softline p-3">
              <div className="flex gap-2">
                <input
                  className="input"
                  value={input}
                  onChange={(event) => setInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" && !event.shiftKey) {
                      event.preventDefault();
                      void send(input);
                    }
                  }}
                  placeholder="Ask about exposure, a failed patch, or a silent install recipe"
                  aria-label="Ask the copilot"
                />
                <button className="btn-primary shrink-0" onClick={() => send(input)} disabled={thinking || !input.trim()}>
                  <Send className="h-3.5 w-3.5" />
                  Send
                </button>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-[9.5px] text-faint">
                <Cpu className="h-3 w-3" />
                <span>Model calls are made by the server; this page never stores the API key.</span>
                <span className="ml-auto">Suggestions are not a substitute for change approval.</span>
              </div>
            </div>
          </div>
        </Card>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card title="Root-cause analyzer" subtitle="Paste a failed patch's stderr or exit code">
          <textarea
            className="input min-h-[84px] font-mono text-[10px] leading-relaxed"
            value={stderr}
            onChange={(event) => setStderr(event.target.value)}
            aria-label="Failed patch log"
          />
          <button className="btn-primary mt-2 h-8 w-full" onClick={runRootCause} disabled={rootBusy || !stderr.trim()}>
            {rootBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <TriangleAlert className="h-3 w-3" />}
            Analyse failure
          </button>
          {rootCause && (
            <div className="mt-2 rounded-lg border border-softline bg-canvas p-2.5 text-[10px] leading-relaxed whitespace-pre-wrap text-soft">
              {rootCause.text}
              <div className="mt-1.5 text-[9px] uppercase tracking-wider text-faint">
                {rootCause.source === "model" ? `model · ${settings?.model}` : "local analysis"}
              </div>
            </div>
          )}
        </Card>

        <Card title="Silent recipe generator" subtitle="Needs operator review before use">
          <div className="space-y-2">
            <input
              className="input text-[11px]"
              value={recipeName}
              onChange={(event) => setRecipeName(event.target.value)}
              placeholder="Application name"
              aria-label="Application name"
            />
            <div className="grid grid-cols-2 gap-2">
              <select className="input text-[11px]" value={recipeOS} onChange={(event) => setRecipeOS(event.target.value)} aria-label="Operating system">
                <option value="windows">Windows</option>
                <option value="linux">Linux</option>
                <option value="macos">macOS</option>
              </select>
              <select className="input text-[11px]" value={recipeInstaller} onChange={(event) => setRecipeInstaller(event.target.value)} aria-label="Installer type">
                <option value="msi">MSI</option>
                <option value="exe">EXE</option>
                <option value="pkg">PKG</option>
                <option value="dmg">DMG</option>
                <option value="deb">DEB</option>
                <option value="rpm">RPM</option>
              </select>
            </div>
            <button className="btn h-8 w-full" onClick={runRecipe} disabled={recipeBusy || !recipeName.trim()}>
              {recipeBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Terminal className="h-3 w-3" />}
              Generate recipe
            </button>
          </div>
          {recipe ? (
            <div className="mt-2 rounded-lg border border-softline bg-canvas p-2.5 font-mono text-[9.5px] leading-relaxed whitespace-pre-wrap text-muted">
              {recipe.text}
              <div className="mt-1.5 font-sans text-[9px] uppercase tracking-wider text-faint">
                {recipe.source === "model" ? `model · ${settings?.model}` : "local recipe"}
              </div>
            </div>
          ) : (
            <div className="mt-2 flex items-center gap-1.5 text-[10px] text-accent">
              <CheckCircle2 className="h-3 w-3" /> Recipe is shaped for the custom apps table
            </div>
          )}
        </Card>

        <Card title="Risk narration" subtitle="Optional local model">
          <button className="btn-primary h-8 w-full" onClick={runFleetBrief} disabled={briefBusy}>
            {briefBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Wand2 className="h-3 w-3" />}
            Run fleet brief
          </button>
          <div className="mt-2 flex items-center gap-2 text-[10.5px] text-soft">
            <Wand2 className="h-3.5 w-3.5 text-violet" /> KEV first, then EPSS, then ring impact.
          </div>
          <ProgressBar value={72} tone="violet" className="mt-2" />
          {brief ? (
            <div className="mt-2 rounded-lg border border-softline bg-canvas p-2.5 text-[10px] leading-relaxed whitespace-pre-wrap text-soft">
              {brief.text}
              <div className="mt-1.5 text-[9px] uppercase tracking-wider text-faint">
                {brief.source === "model" ? `model · ${settings?.model}` : "local analysis"}
              </div>
            </div>
          ) : (
            <div className="mt-2 text-[10px] leading-relaxed text-muted">
              A model can draft the words; the operator still approves each patch. Every model call is
              recorded in the audit trail with actor type <span className="text-soft">llm</span>.
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
