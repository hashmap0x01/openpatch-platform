import { useMemo, useState } from "react";
import {
  Bot,
  Check,
  ChevronRight,
  Cpu,
  Loader2,
  Lock,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  Terminal,
  TriangleAlert,
  Wand2,
  Zap,
} from "lucide-react";
import { useFleet } from "@/lib/fleet";
import { testOllama } from "@/lib/api";
import { pct, relTime } from "@/lib/format";
import { Badge, Card, ProgressBar, Toggle } from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

interface Message {
  id: number;
  role: "assistant" | "user";
  text: string;
  meta?: string;
}

const PROMPTS = [
  {
    title: "Fleet risk brief",
    text: "Rank the fleet this week by CISA KEV, EPSS and patch ring. What should I patch first?",
    icon: ShieldCheck,
  },
  {
    title: "Silent install recipe",
    text: "Write a silent install and uninstall recipe for a generic MSI, with a detection command.",
    icon: Terminal,
  },
  {
    title: "Failed patch root cause",
    text: "A Windows cumulative update failed with exit code 1603. What should I check?",
    icon: TriangleAlert,
  },
];

export function Copilot() {
  const fleet = useFleet();
  const toast = useToast();
  const [messages, setMessages] = useState<Message[]>([
    {
      id: 1,
      role: "assistant",
      meta: "local preview",
      text: "I can work from the fleet snapshot without sending data outside your server. Ask for a risk brief, a silent-install recipe, or a root-cause read on a failed patch. In this preview I answer with local rules; the server can call a configured Ollama or OpenAI-compatible endpoint for live narration.",
    },
  ]);
  const [input, setInput] = useState("");
  const [thinking, setThinking] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [endpoint, setEndpoint] = useState("http://localhost:11434/v1");
  const [model, setModel] = useState("llama3.1:8b");
  const [testing, setTesting] = useState(false);

  const context = useMemo(() => {
    const { nodes, totals, rings } = fleet.snapshot;
    const kev = fleet.snapshot.vulnerabilities.filter((vuln) => vuln.is_cisa_kev);
    return { nodes, totals, rings, kev };
  }, [fleet.snapshot]);

  const answer = (prompt: string): string => {
    const lower = prompt.toLowerCase();
    if (lower.includes("1603") || lower.includes("fail") || lower.includes("root cause")) {
      return [
        "Exit code 1603 is the Windows Installer's generic failure. Check, in order:",
        "1. A reboot was already pending before the install. Clear the pending file-rename key, reboot, retry.",
        "2. The installing service account lacks local admin or write access to the installer cache.",
        "3. The .msu package does not match the OS build (x64 vs ARM, client vs server).",
        "4. Antivirus or a file-lock from another MSI blocked the transaction.",
        "Collect the CBS and WindowsUpdate logs, then re-run with verbose logging. Test on the canary ring first.",
      ].join("\n");
    }
    if (lower.includes("recipe") || lower.includes("silent") || lower.includes("install")) {
      return [
        "A safe shape for a custom app entry:",
        "• Install: msiexec /i package.msi /qn /norestart ALLUSERS=1",
        "• Uninstall: msiexec /x {PRODUCT-GUID} /qn /norestart",
        "• Detect: read the Uninstall registry key and compare DisplayVersion to the target.",
        "Store the SHA-256, test the recipe on one canary endpoint, and keep a rollback copy of the previous installer. The server will not run an unsigned command you have not reviewed.",
      ].join("\n");
    }
    return [
      `Across ${context.nodes.length} endpoints, ${context.totals.open_vulnerabilities} findings are open and ${context.totals.kev_vulnerabilities} are known-exploited.`,
      context.kev.length
        ? `Start with ${context.kev.slice(0, 3).map((vuln) => `${vuln.cve_id} (CVSS ${vuln.cvss_v3_score.toFixed(1)}, EPSS ${pct(vuln.epss_score * 100)})`).join(", ")}.`
        : "No KEV findings are in the current local feed.",
      "Order: canary first for a single maintenance window, then pilot, then production. Hold production if the failure rate crosses its budget. Reboot policy: automatic on canary, user-deferrable on pilot, manual on production.",
      "Caveat: this is a rule-based preview, not a model call. Verify the CVE-to-package match before approving.",
    ].join("\n");
  };

  const send = (text: string) => {
    const prompt = text.trim();
    if (!prompt) return;
    const user: Message = { id: Date.now(), role: "user", text: prompt };
    setMessages((prev) => [...prev, user]);
    setInput("");
    setThinking(true);
    window.setTimeout(() => {
      setMessages((prev) => [
        ...prev,
        { id: Date.now() + 1, role: "assistant", text: answer(prompt), meta: "local preview" },
      ]);
      setThinking(false);
    }, 550);
  };

  const test = async () => {
    if (!fleet.isLive) {
      toast.push("Sample test", "No model endpoint was contacted. Connect a server to test Ollama.", "info");
      return;
    }
    setTesting(true);
    try {
      const result = await testOllama();
      toast.push("Model endpoint answered", JSON.stringify(result).slice(0, 160), "success");
    } catch (error) {
      toast.push("Model endpoint failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      <PageHeader
        title="AI copilot"
        subtitle="Optional local model assistance for triage and recipes"
        badges={<Badge tone="violet" dot>OPTIONAL · LOCAL</Badge>}
        actions={
          <button className="btn" onClick={() => setMessages(messages.slice(0, 1))}>
            <RefreshCw className="h-3.5 w-3.5" /> New chat
          </button>
        }
      />
      <SampleBanner />

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <div className="space-y-3 xl:col-span-4">
          <Card title="Model endpoint" subtitle="OpenAI-compatible; Ollama, vLLM or disabled">
            <div className="space-y-3">
              <Toggle
                checked={enabled}
                onChange={setEnabled}
                label="Copilot enabled"
                description="When off, the server never calls a model."
              />
              <div>
                <label className="label" htmlFor="ai-endpoint">Base URL</label>
                <input id="ai-endpoint" className="input mt-1 font-mono text-[10.5px]" value={endpoint} onChange={(event) => setEndpoint(event.target.value)} disabled={!enabled} />
              </div>
              <div>
                <label className="label" htmlFor="ai-model">Model</label>
                <input id="ai-model" className="input mt-1" value={model} onChange={(event) => setModel(event.target.value)} disabled={!enabled} />
              </div>
              <div className="flex items-center gap-2">
                <button className="btn h-8 flex-1" onClick={test} disabled={!enabled || testing}>
                  {testing ? <Loader2 className="h-3 w-3 animate-spin" /> : <Zap className="h-3 w-3" />}
                  Test connection
                </button>
                <Badge tone={enabled ? "accent" : "neutral"} dot>{enabled ? "configured" : "disabled"}</Badge>
              </div>
              <div className="flex items-start gap-2 rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
                <Lock className="mt-0.5 h-3 w-3 shrink-0 text-accent" />
                Prompts and fleet fields stay on your server. Nothing is sent to a hosted vendor unless you
                point the URL at one.
              </div>
            </div>
          </Card>

          <Card title="Prompt library" subtitle="Start with a focused question">
            <div className="space-y-2">
              {PROMPTS.map((prompt) => (
                <button
                  key={prompt.title}
                  className="flex w-full items-start gap-2.5 rounded-lg border border-softline bg-raised/30 p-3 text-left transition hover:border-faint/50 hover:bg-raised"
                  onClick={() => send(prompt.text)}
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
                ["Model data", enabled ? "within your network" : "disabled"],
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
              <Badge tone="violet">PREVIEW</Badge>
            </span>
          }
          subtitle="The answers below are local rules over the current snapshot, not live model output."
          bodyClass="p-0"
          action={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "live data" : "sample data"}</Badge>}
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
                      send(input);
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
                <span>Model calls are made by the server worker. This page never holds an API key.</span>
                <span className="ml-auto">Suggestions are not a substitute for change approval.</span>
              </div>
            </div>
          </div>
        </Card>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Card title="Root-cause analyzer" subtitle="Paste a failed patch's stderr">
          <div className="rounded-lg border border-softline bg-canvas p-3 font-mono text-[9.5px] leading-relaxed text-muted">
            Installer returned 1603: a reboot was required before this update could apply.
          </div>
          <div className="mt-2 flex items-center gap-2 text-[10px] text-amber">
            <TriangleAlert className="h-3 w-3" /> Pending reboot marker found
            <ChevronRight className="ml-auto h-3 w-3" />
          </div>
        </Card>
        <Card title="Silent recipe generator" subtitle="Needs operator review before use">
          <div className="space-y-1.5 font-mono text-[9.5px] text-muted">
            <div>install: msiexec /i app.msi /qn /norestart</div>
            <div>uninstall: msiexec /x {"{GUID}"} /qn /norestart</div>
            <div>detect: reg query Uninstall\... /v DisplayVersion</div>
          </div>
          <div className="mt-2 flex items-center gap-1.5 text-[10px] text-accent">
            <Check className="h-3 w-3" /> Recipe shaped for the custom_apps table
          </div>
        </Card>
        <Card title="Risk narration" subtitle="Optional local model">
          <div className="flex items-center gap-2 text-[10.5px] text-soft">
            <Wand2 className="h-3.5 w-3.5 text-violet" /> KEV first, then EPSS, then ring impact.
          </div>
          <ProgressBar value={72} tone="violet" className="mt-2" />
          <div className="mt-2 text-[10px] leading-relaxed text-muted">
            A model can draft the words; the operator still approves each patch. Every model call is
            recorded in the audit trail with actor type <span className="text-soft">llm</span>.
          </div>
        </Card>
      </div>
    </>
  );
}
