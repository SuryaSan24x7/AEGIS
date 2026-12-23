import { useMemo, useState } from "react";
import { useServerFn } from "@tanstack/react-start";
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Check,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Clock3,
  Code2,
  Download,
  FileCode2,
  ExternalLink,
  Filter,
  Gauge,
  Layers3,
  ListChecks,
  MessageSquareText,
  Play,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Radio,
  Timer,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { toast } from "sonner";
import { CodeViewer } from "@/components/audit/CodeViewer";
import { ScanForm, type ScanSubmit } from "@/components/audit/ScanForm";
import { SEVERITIES, SEV_STYLE, SeverityChip } from "@/components/audit/severity";
import { WaitlistSignup } from "@/components/audit/WaitlistSignup";
import { AuditQaPanel } from "@/components/audit/AuditQaPanel";
import { DEMO_FILES, DEMO_LABEL } from "@/lib/audit/demo";
import { NETWORKS, getNetwork } from "@/lib/audit/networks";
import { getOnchainInfo } from "@/lib/audit/onchain.functions";
import { runPipeline } from "@/lib/audit/pipeline";
import { downloadFoundrySourceBundle, hasVerifiedSource } from "@/lib/audit/foundry-export";
import { SCANNERS } from "@/lib/audit/scanners";
import type { AuditQaCitation } from "@/lib/audit/qa";
import { useAuditStore } from "@/lib/audit/store";
import type { Audit, Finding, Severity } from "@/lib/audit/types";
import { cn } from "@/lib/utils";

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "informational", "optimization"];

export function AuditWorkspace() {
  const audits = useAuditStore((state) => state.audits);
  const currentId = useAuditStore((state) => state.currentId);
  const running = useAuditStore((state) => state.running);
  const upsert = useAuditStore((state) => state.upsert);
  const setRunning = useAuditStore((state) => state.setRunning);
  const selectAudit = useAuditStore((state) => state.select);
  const current = audits.find((audit) => audit.id === currentId);
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<Set<Severity>>(new Set());
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [selectedSourceFile, setSelectedSourceFile] = useState("");
  const [activeView, setActiveView] = useState("findings");
  const fetchOnchain = useServerFn(getOnchainInfo);

  function saveFoundryBundle(audit: Audit) {
    try {
      const filename = downloadFoundrySourceBundle(audit);
      if (filename) toast.success(`Foundry source bundle downloaded · ${filename}`);
    } catch (error) {
      toast.error(
        `Could not export verified source: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  async function handleScan(request: ScanSubmit) {
    setRunning(true);
    setSelectedFindingId(null);
    setActiveView("findings");
    const auditRequest = {
      ...request,
      ...(request.inputKind === "address"
        ? {
            fetchOnchain: ({ chainId, address }: { chainId: number; address: string }) =>
              fetchOnchain({ data: { chainId, address } }),
          }
        : {}),
    };
    const result = await runPipeline(auditRequest, upsert);
    setRunning(false);
    if (result.status === "error") toast.error(result.error ?? "The audit could not be completed.");
    else {
      toast.success(`Audit complete · ${result.findings.length} unique finding${result.findings.length === 1 ? "" : "s"}`);
      if (request.inputKind === "address" && hasVerifiedSource(result)) saveFoundryBundle(result);
    }
  }

  const visibleFindings = useMemo(() => {
    if (!current) return [];
    const normalizedQuery = query.trim().toLowerCase();
    return current.findings.filter((finding) => {
      const matchesSeverity = severityFilter.size === 0 || severityFilter.has(finding.severity);
      const haystack = [
        finding.title,
        finding.description,
        finding.contract,
        finding.function,
        finding.sourceFile,
        finding.scanner,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return matchesSeverity && (!normalizedQuery || haystack.includes(normalizedQuery));
    });
  }, [current, query, severityFilter]);

  const selectedFinding = current?.findings.find((finding) => finding.id === selectedFindingId);
  const selectedFile = selectedFinding?.sourceFile ?? current?.project?.files.find((file) => file.path.endsWith(".sol"))?.path;
  const selectedCode = current?.project?.files.find((file) => file.path === selectedFile)?.content ?? "";
  const selectedLines = selectedFinding?.lineStart
    ? Array.from({ length: Math.max(1, (selectedFinding.lineEnd ?? selectedFinding.lineStart) - selectedFinding.lineStart + 1) }, (_, index) => (selectedFinding.lineStart ?? 1) + index)
    : [];
  const completedStages = current?.stages.filter((stage) => stage.status === "done" || stage.status === "skipped").length ?? 0;
  const stageProgress = current?.stages.length ? Math.round((completedStages / current.stages.length) * 100) : 0;
  const tally = useMemo(() => countFindings(current?.findings ?? []), [current?.findings]);

  function toggleSeverity(severity: Severity) {
    setSeverityFilter((active) => {
      const next = new Set(active);
      if (next.has(severity)) next.delete(severity);
      else next.add(severity);
      return next;
    });
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border/80">
        <div className="mx-auto flex min-h-16 max-w-[1540px] items-center justify-between gap-4 px-4 sm:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-md border border-primary/30 bg-primary/10 text-primary">
              <Shield className="size-5" />
            </div>
            <div className="min-w-0">
              <p className="font-display text-base font-semibold tracking-wide">AEGIS</p>
              <p className="hidden text-[10px] uppercase tracking-[0.14em] text-muted-foreground sm:block">Smart contract security</p>
            </div>
          </div>
          <div className="hidden items-center gap-2 text-xs text-muted-foreground md:flex">
            <span className="size-1.5 rounded-full bg-primary" />
            Local analysis engines ready
          </div>
          <div className="flex items-center gap-2">
            {running ? (
              <span className="inline-flex items-center gap-2 text-xs text-primary"><Activity className="size-4 animate-pulse" /> Scanning</span>
            ) : (
              <span className="inline-flex items-center gap-2 text-xs text-muted-foreground"><ShieldCheck className="size-4 text-primary" /> Workspace</span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1540px] px-4 pb-12 pt-6 sm:px-7 sm:pt-8">
        <section className="mb-6 flex flex-col justify-between gap-4 border-b border-border/70 pb-5 sm:flex-row sm:items-end">
          <div>
            <p className="mb-2 flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-primary">
              <span className="size-1.5 rounded-full bg-primary" /> Security operations / Solidity
            </p>
            <h1 className="font-display text-2xl font-semibold sm:text-3xl">Audit workspace</h1>
            <p className="mt-2 max-w-2xl text-sm text-muted-foreground">Inspect deployed contracts or analyze a source repository across static, symbolic, fuzzing, and bytecode checks.</p>
          </div>
          {audits.length > 0 && (
            <div className="flex max-w-full items-center gap-2 overflow-x-auto pb-1">
              <span className="shrink-0 text-[10px] uppercase tracking-wider text-muted-foreground">Recent</span>
              {audits.slice(0, 4).map((audit) => (
                <Button
                  key={audit.id}
                  type="button"
                  variant={audit.id === currentId ? "secondary" : "outline"}
                  size="sm"
                  className="max-w-44 shrink-0 justify-start truncate font-mono text-[11px]"
                  onClick={() => {
                    selectAudit(audit.id);
                    setSelectedFindingId(null);
                  }}
                  title={audit.label}
                >
                  {audit.label}
                </Button>
              ))}
            </div>
          )}
        </section>

        <div className="grid items-start gap-6 xl:grid-cols-[minmax(330px,0.78fr)_minmax(0,1.7fr)]">
          <aside className="space-y-5 xl:sticky xl:top-5">
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-sm font-semibold"><Play className="size-4 text-primary" /> New analysis</h2>
              <span className="font-mono text-[10px] text-muted-foreground">01 / INPUT</span>
            </div>
            <ScanForm onSubmit={(request) => void handleScan(request)} running={running} />
            <EngineReadiness />
          </aside>

          <section className="min-w-0 space-y-5" aria-live="polite">
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-sm font-semibold"><Activity className="size-4 text-primary" /> Analysis report</h2>
              <div className="flex items-center gap-3">
                {current && <span className="font-mono text-[10px] uppercase text-muted-foreground">{current.status} · {formatDate(current.createdAt)}</span>}
                {current && hasVerifiedSource(current) && (
                  <Button type="button" variant="outline" size="sm" onClick={() => saveFoundryBundle(current)}>
                    <Download className="size-3.5" /> Foundry ZIP
                  </Button>
                )}
              </div>
            </div>
            {current ? (
              <>
                <AuditOverview audit={current} tallies={tally} progress={stageProgress} />
                <PipelineStages audit={current} />
                {current.status === "error" && current.error && (
                  <div className="flex items-start gap-3 border border-destructive/40 bg-destructive/10 p-4 text-sm text-destructive">
                    <CircleAlert className="mt-0.5 size-4 shrink-0" /><p>{current.error}</p>
                  </div>
                )}
                <Tabs value={activeView} onValueChange={setActiveView}>
                  <TabsList className="h-10 w-full justify-start rounded-none border-b border-border bg-transparent p-0">
                    <TabsTrigger value="findings" className="h-10 rounded-none border-b-2 border-transparent px-4 data-[state=active]:border-primary data-[state=active]:bg-transparent">Findings <span className="ml-2 font-mono text-[10px] text-muted-foreground">{current.findings.length}</span></TabsTrigger>
                    <TabsTrigger value="summary" className="h-10 rounded-none border-b-2 border-transparent px-4 data-[state=active]:border-primary data-[state=active]:bg-transparent">Triage</TabsTrigger>
                    <TabsTrigger value="source" className="h-10 rounded-none border-b-2 border-transparent px-4 data-[state=active]:border-primary data-[state=active]:bg-transparent">Source</TabsTrigger>
                    <TabsTrigger value="questions" className="h-10 rounded-none border-b-2 border-transparent px-4 data-[state=active]:border-primary data-[state=active]:bg-transparent"><MessageSquareText className="mr-2 size-3.5" />Ask</TabsTrigger>
                  </TabsList>
                  <TabsContent value="findings" className="mt-4">
                    <FindingPanel
                      findings={visibleFindings}
                      total={current.findings.length}
                      query={query}
                      setQuery={setQuery}
                      severityFilter={severityFilter}
                      onToggleSeverity={toggleSeverity}
                      selectedFindingId={selectedFindingId}
                      onSelect={setSelectedFindingId}
                      selectedFinding={selectedFinding}
                      selectedFile={selectedFile}
                      selectedCode={selectedCode}
                      selectedLines={selectedLines}
                      files={current.project?.files ?? []}
                    />
                  </TabsContent>
                  <TabsContent value="summary" className="mt-4">
                    <TriagePanel audit={current} onSelectFinding={(id) => { setSelectedFindingId(id); setActiveView("findings"); }} />
                  </TabsContent>
                  <TabsContent value="source" className="mt-4">
                    <SourcePanel audit={current} activeFile={selectedSourceFile} onSelectFile={setSelectedSourceFile} />
                  </TabsContent>
                  <TabsContent value="questions" className="mt-4">
                    <AuditQaPanel
                      key={current.id}
                      audit={current}
                      onOpenCitation={(citation) => openAuditCitation(citation, {
                        setActiveView,
                        setSelectedFindingId,
                        setSelectedSourceFile,
                      })}
                    />
                  </TabsContent>
                </Tabs>
              </>
            ) : (
              <EmptyReport onStartDemo={() => void handleScan({ inputKind: "demo", label: DEMO_LABEL, files: DEMO_FILES, enabledScanners: SCANNERS.map((scanner) => scanner.name) })} />
            )}
          </section>
        </div>

        <section
          aria-labelledby="waitlist-heading"
          className="mt-10 grid gap-4 border-y border-border/70 bg-card/30 py-4 sm:grid-cols-[minmax(0,1.1fr)_minmax(17rem,0.9fr)] sm:items-center sm:gap-8 sm:py-5"
        >
          <div>
            <p className="mb-2 flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.14em] text-primary">
              <Radio className="size-3.5" aria-hidden="true" /> Aegis early access
            </p>
            <h2 id="waitlist-heading" className="font-display text-lg font-semibold">
              Get early access to Aegis
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">
              Join the list and register your interest in the smart contract security workspace.
            </p>
          </div>
          <WaitlistSignup />
        </section>
      </main>
    </div>
  );
}

function countFindings(findings: Finding[]) {
  return SEVERITY_ORDER.reduce<Record<Severity, number>>((counts, severity) => {
    counts[severity] = findings.filter((finding) => finding.severity === severity).length;
    return counts;
  }, { critical: 0, high: 0, medium: 0, low: 0, informational: 0, optimization: 0 });
}

function formatDate(timestamp: number) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(timestamp);
}

function AuditOverview({ audit, tallies, progress }: { audit: Audit; tallies: Record<Severity, number>; progress: number }) {
  const score = audit.score?.score;
  const scoreLabel = score === undefined ? "—" : String(score);
  const contractCount = audit.project?.contracts.length ?? 0;
  const functionCount = audit.project?.contracts.reduce((sum, contract) => sum + contract.functions.length, 0) ?? 0;
  const topSeverity = SEVERITY_ORDER.find((severity) => tallies[severity] > 0);
  const explorer = audit.network ? getNetwork(audit.network.chainId)?.explorer : undefined;
  const implementation = audit.onchain?.proxy?.implementation;
  return (
    <div className="border-y border-border bg-card/50">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border px-4 py-4 sm:px-5">
        <div className="min-w-0">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase text-primary"><span className="size-1.5 rounded-full bg-primary" /> {audit.inputKind} audit</span>
            {audit.network && <span className="font-mono text-[10px] text-muted-foreground">{audit.network.name}</span>}
            {audit.reference && (
              <span className="border border-primary/30 px-1.5 py-0.5 font-mono text-[9px] text-primary">
                {audit.reference.protocol} · {audit.reference.name}
                {audit.reference.eid !== undefined ? ` · EID ${audit.reference.eid}` : ""}
              </span>
            )}
          </div>
          <h3 className="break-words font-mono text-sm font-medium">{audit.label}</h3>
          {audit.address && <p className="mt-1 break-all font-mono text-[11px] text-muted-foreground">{audit.address}</p>}
          {explorer && audit.address && (
            <a
              href={`${explorer}/address/${audit.address}`}
              target="_blank"
              rel="noreferrer"
              className="mt-1 inline-flex items-center gap-1 text-[10px] text-primary hover:underline"
            >
              View on block explorer <ExternalLink className="size-3" />
            </a>
          )}
          {implementation && (
            <p className="mt-2 break-all border-l border-primary/40 pl-2 font-mono text-[10px] text-muted-foreground">
              {audit.onchain?.proxy?.type} implementation: {implementation}
              {audit.onchain?.implementationSource ? " · verified source included" : ""}
            </p>
          )}
        </div>
        <div className="flex items-center gap-2 text-xs">
          {audit.status === "done" ? <CircleCheck className="size-4 text-primary" /> : audit.status === "error" ? <CircleAlert className="size-4 text-destructive" /> : <Activity className="size-4 animate-pulse text-primary" />}
          <span className="capitalize text-muted-foreground">{audit.status === "done" ? "Analysis complete" : audit.status === "error" ? "Analysis stopped" : "Analysis in progress"}</span>
        </div>
      </div>
      <div className="grid grid-cols-2 divide-x divide-y divide-border sm:grid-cols-4 sm:divide-y-0">
        <div className="flex min-h-[112px] flex-col justify-between p-4 sm:p-5">
          <p className="flex items-center gap-2 text-[10px] uppercase tracking-wider text-muted-foreground"><Gauge className="size-3.5" /> Security score</p>
          <div className="flex items-end gap-2"><span className="font-display text-3xl font-semibold tabular-nums">{scoreLabel}</span><span className="pb-1 font-mono text-xs text-muted-foreground">/100 {audit.score?.grade && `· ${audit.score.grade}`}</span></div>
        </div>
        <div className="flex min-h-[112px] flex-col justify-between p-4 sm:p-5">
          <p className="flex items-center gap-2 text-[10px] uppercase tracking-wider text-muted-foreground"><ShieldAlert className="size-3.5" /> Findings</p>
          <div className="flex items-end gap-2"><span className="font-display text-3xl font-semibold tabular-nums">{audit.findings.length}</span>{topSeverity && <SeverityChip severity={topSeverity} className="mb-1" />}</div>
        </div>
        <div className="flex min-h-[112px] flex-col justify-between p-4 sm:p-5">
          <p className="flex items-center gap-2 text-[10px] uppercase tracking-wider text-muted-foreground"><Layers3 className="size-3.5" /> Contracts</p>
          <div className="flex items-end gap-2"><span className="font-display text-3xl font-semibold tabular-nums">{contractCount}</span><span className="pb-1 font-mono text-xs text-muted-foreground">{functionCount} functions</span></div>
        </div>
        <div className="flex min-h-[112px] flex-col justify-between p-4 sm:p-5">
          <p className="flex items-center gap-2 text-[10px] uppercase tracking-wider text-muted-foreground"><ListChecks className="size-3.5" /> Pipeline</p>
          <div><div className="mb-2 flex items-end justify-between"><span className="font-display text-2xl font-semibold tabular-nums">{progress}%</span><span className="font-mono text-[10px] text-muted-foreground">{audit.stages.filter((stage) => stage.status === "done" || stage.status === "skipped").length}/{audit.stages.length} stages</span></div><Progress value={progress} className="h-1.5" /></div>
        </div>
      </div>
      {audit.findings.length > 0 && (
        <div className="flex flex-wrap gap-x-4 gap-y-2 border-t border-border px-4 py-3 sm:px-5">
          {SEVERITY_ORDER.map((severity) => tallies[severity] > 0 && (
            <span key={severity} className={cn("font-mono text-[10px] uppercase", SEV_STYLE[severity].text)}>{severity === "informational" ? "info" : severity} <span className="ml-1 text-foreground">{tallies[severity]}</span></span>
          ))}
        </div>
      )}
    </div>
  );
}

function PipelineStages({ audit }: { audit: Audit }) {
  const isRunning = audit.status === "running";
  return (
    <details className="group border-b border-border pb-3" open={isRunning}>
      <summary className="flex cursor-pointer list-none items-center justify-between gap-4 py-1 text-xs">
        <span className="flex items-center gap-2 font-medium"><Timer className="size-3.5 text-primary" /> Pipeline stages <span className="font-mono text-muted-foreground">{audit.stages.filter((stage) => stage.status === "done" || stage.status === "skipped").length}/{audit.stages.length}</span></span>
        <ChevronRight className="size-4 text-muted-foreground transition-transform group-open:rotate-90" />
      </summary>
      <div className="mt-3 grid gap-x-6 gap-y-2 sm:grid-cols-2">
        {audit.stages.map((stage) => {
          const Icon = stage.status === "done" ? Check : stage.status === "error" ? X : stage.status === "running" ? Activity : stage.status === "skipped" ? ArrowDownRight : Clock3;
          return (
            <div key={stage.id} className="flex min-w-0 items-start gap-2 border-l border-border pl-3">
              <Icon className={cn("mt-0.5 size-3.5 shrink-0", stage.status === "done" ? "text-primary" : stage.status === "error" ? "text-destructive" : stage.status === "running" ? "animate-pulse text-high" : "text-muted-foreground")} />
              <div className="min-w-0 flex-1">
                <p className="truncate text-[11px]">{stage.label}</p>
                {stage.detail && <p className="mt-0.5 break-words font-mono text-[10px] text-muted-foreground">{stage.detail}</p>}
              </div>
              {stage.durationMs !== undefined && <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{stage.durationMs}ms</span>}
            </div>
          );
        })}
      </div>
    </details>
  );
}

function FindingPanel({
  findings, total, query, setQuery, severityFilter, onToggleSeverity, selectedFindingId, onSelect, selectedFinding, selectedFile, selectedCode, selectedLines, files,
}: {
  findings: Finding[];
  total: number;
  query: string;
  setQuery: (value: string) => void;
  severityFilter: Set<Severity>;
  onToggleSeverity: (severity: Severity) => void;
  selectedFindingId: string | null;
  onSelect: (id: string | null) => void;
  selectedFinding: Finding | undefined;
  selectedFile: string | undefined;
  selectedCode: string;
  selectedLines: number[];
  files: { path: string; content: string }[];
}) {
  return (
    <div className="grid min-w-0 gap-5 2xl:grid-cols-[minmax(300px,0.9fr)_minmax(0,1.1fr)]">
      <div className="min-w-0">
        <div className="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative min-w-0 flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search findings" className="pl-9" aria-label="Search findings" />
          </div>
          {(query || severityFilter.size > 0) && <Button type="button" variant="ghost" size="sm" onClick={() => { setQuery(""); severityFilter.forEach(onToggleSeverity); }}><X className="size-3.5" /> Clear</Button>}
        </div>
        <div className="mb-3 flex items-center gap-1.5 overflow-x-auto pb-1">
          <Filter className="mr-1 size-3.5 shrink-0 text-muted-foreground" />
          {SEVERITIES.map((severity) => (
            <Button key={severity} type="button" variant={severityFilter.has(severity) ? "secondary" : "ghost"} size="sm" onClick={() => onToggleSeverity(severity)} className={cn("h-7 shrink-0 px-2 font-mono text-[9px] uppercase", severityFilter.has(severity) && SEV_STYLE[severity].text)}>{severity === "informational" ? "Info" : severity}</Button>
          ))}
          <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground">{findings.length}/{total}</span>
        </div>
        <div className="divide-y divide-border border-y border-border">
          {findings.length ? findings.map((finding) => (
            <FindingRow key={finding.id} finding={finding} active={finding.id === selectedFindingId} onClick={() => onSelect(finding.id === selectedFindingId ? null : finding.id)} />
          )) : (
            <div className="py-12 text-center">
              <ShieldCheck className="mx-auto size-7 text-primary" />
              <p className="mt-3 text-sm font-medium">{total === 0 ? "No findings detected" : "No matching findings"}</p>
              <p className="mt-1 text-xs text-muted-foreground">{total === 0 ? "No active engine reported an issue in this scan." : "Adjust the search or severity filters."}</p>
            </div>
          )}
        </div>
      </div>
      <div className="min-w-0 border-t border-border pt-4 2xl:border-l 2xl:border-t-0 2xl:pl-5 2xl:pt-0">
        {selectedFinding ? (
          <FindingDetail finding={selectedFinding} file={selectedFile} code={selectedCode} lines={selectedLines} />
        ) : selectedFile && selectedCode ? (
          <div>
            <div className="mb-3 flex items-center gap-2"><FileCode2 className="size-4 text-primary" /><span className="truncate font-mono text-xs">{selectedFile}</span></div>
            <CodeViewer code={selectedCode} className="max-h-[620px]" />
            {files.length > 1 && <p className="mt-2 text-[10px] text-muted-foreground">{files.length} source files in this project</p>}
          </div>
        ) : (
          <div className="flex min-h-52 flex-col items-center justify-center border border-dashed border-border px-6 text-center">
            <Code2 className="size-6 text-muted-foreground" />
            <p className="mt-3 text-sm font-medium">Select a finding to inspect</p>
            <p className="mt-1 text-xs text-muted-foreground">Source evidence and remediation guidance appear here.</p>
          </div>
        )}
      </div>
    </div>
  );
}

function FindingRow({ finding, active, onClick }: { finding: Finding; active: boolean; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} className={cn("flex w-full items-start gap-3 px-3 py-3 text-left transition-colors hover:bg-accent/60", active && "bg-accent")}>
      <span className={cn("mt-1.5 size-2 shrink-0 rounded-full", SEV_STYLE[finding.severity].dot)} />
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-2">
          <span className="break-words text-xs font-medium leading-5">{finding.title}</span>
          <SeverityChip severity={finding.severity} className="shrink-0" />
        </span>
        <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[10px] text-muted-foreground">
          <span>{finding.contract ?? "Project"}{finding.function ? `.${finding.function}()` : ""}</span>
          {finding.lineStart && <span>line {finding.lineStart}</span>}
          <span>{finding.scanner}</span>
        </span>
      </span>
      {finding.correlatedBy.length > 0 && <span className="shrink-0 font-mono text-[9px] text-primary">+{finding.correlatedBy.length}</span>}
      <ChevronRight className={cn("mt-1 size-3.5 shrink-0 text-muted-foreground", active && "text-primary")} />
    </button>
  );
}

function FindingDetail({ finding, file, code, lines }: { finding: Finding; file: string | undefined; code: string; lines: number[] }) {
  return (
    <article className="min-w-0">
      <div className="mb-4 flex flex-wrap items-center gap-2"><SeverityChip severity={finding.severity} /><span className="font-mono text-[10px] text-muted-foreground">{finding.confidence} confidence</span>{finding.aiVerdict && <span className="font-mono text-[10px] text-primary">{finding.aiVerdict}</span>}</div>
      <h3 className="text-base font-semibold leading-6">{finding.title}</h3>
      <p className="mt-2 text-xs leading-5 text-muted-foreground">{finding.description}</p>
      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <div className="border-l-2 border-critical/70 pl-3"><p className="mb-1 text-[10px] uppercase tracking-wider text-muted-foreground">Impact</p><p className="text-xs leading-5">{finding.impact}</p></div>
        <div className="border-l-2 border-primary/70 pl-3"><p className="mb-1 text-[10px] uppercase tracking-wider text-muted-foreground">Recommendation</p><p className="text-xs leading-5">{finding.recommendation}</p></div>
      </div>
      {finding.evidence && <div className="mt-4 border border-border bg-background px-3 py-2"><p className="mb-1 text-[10px] uppercase tracking-wider text-muted-foreground">Evidence</p><p className="break-words font-mono text-[10px] leading-5">{finding.evidence}</p></div>}
      {code && <div className="mt-4"><div className="mb-2 flex items-center justify-between gap-2"><span className="truncate font-mono text-[10px] text-muted-foreground">{file} {finding.lineStart ? `· L${finding.lineStart}` : ""}</span><span className="font-mono text-[9px] text-muted-foreground">{finding.scanner}</span></div><CodeViewer code={code} highlightLines={lines} {...(finding.lineStart === undefined ? {} : { focusLine: finding.lineStart })} maxHeight="330px" /></div>}
      <div className="mt-4 flex flex-wrap gap-2 font-mono text-[9px] text-muted-foreground">
        <span className="border border-border px-2 py-1">{finding.vulnerabilityClass}</span>
        {finding.swc && <span className="border border-border px-2 py-1">{finding.swc}</span>}
        {finding.cwe && <span className="border border-border px-2 py-1">{finding.cwe}</span>}
        {finding.correlatedBy.map((scanner) => <span key={scanner} className="border border-primary/30 px-2 py-1 text-primary">confirmed by {scanner}</span>)}
      </div>
    </article>
  );
}

function TriagePanel({ audit, onSelectFinding }: { audit: Audit; onSelectFinding: (id: string) => void }) {
  const summary = audit.aiSummary;
  if (!summary) return <div className="border-y border-border py-12 text-center text-sm text-muted-foreground">Triage summary is generated when analysis completes.</div>;
  const priorityFindings = summary.prioritizedFindingIds.map((id) => audit.findings.find((finding) => finding.id === id)).filter((finding): finding is Finding => Boolean(finding));
  return (
    <div className="space-y-5">
      <section className="border-y border-border bg-card/40 px-4 py-4 sm:px-5">
        <p className="mb-2 flex items-center gap-2 text-[10px] uppercase tracking-wider text-primary"><ListChecks className="size-3.5" /> Executive summary <span className="text-muted-foreground">· rules-based triage</span></p>
        <p className="text-sm leading-6">{summary.executiveSummary}</p>
      </section>
      {priorityFindings.length > 0 && <section><h3 className="mb-2 flex items-center gap-2 text-xs font-semibold"><ArrowUpRight className="size-3.5 text-high" /> Remediation queue</h3><div className="divide-y divide-border border-y border-border">{priorityFindings.slice(0, 8).map((finding, index) => <button type="button" key={finding.id} onClick={() => onSelectFinding(finding.id)} className="flex w-full items-center gap-3 py-3 text-left hover:bg-accent/50"><span className="font-mono text-[10px] text-muted-foreground">{String(index + 1).padStart(2, "0")}</span><span className="min-w-0 flex-1"><span className="block truncate text-xs font-medium">{finding.title}</span><span className="mt-1 block truncate text-[10px] text-muted-foreground">{finding.recommendation}</span></span><SeverityChip severity={finding.severity} /></button>)}</div></section>}
      {summary.attackScenarios.length > 0 && <section><h3 className="mb-2 flex items-center gap-2 text-xs font-semibold"><ShieldAlert className="size-3.5 text-critical" /> Attack scenarios</h3><div className="divide-y divide-border border-y border-border">{summary.attackScenarios.map((scenario) => <div key={scenario.findingId} className="py-3"><p className="mb-1 text-[10px] font-mono text-primary">{audit.findings.find((finding) => finding.id === scenario.findingId)?.title ?? "Finding"}</p><p className="text-xs leading-5 text-muted-foreground">{scenario.scenario}</p></div>)}</div></section>}
      {summary.architecturalRisks.length > 0 && <section><h3 className="mb-2 text-xs font-semibold">Architectural risks</h3><ul className="space-y-2">{summary.architecturalRisks.map((risk) => <li key={risk} className="flex gap-2 text-xs leading-5 text-muted-foreground"><CircleAlert className="mt-0.5 size-3.5 shrink-0 text-high" />{risk}</li>)}</ul></section>}
      {summary.falsePositiveNotes.length > 0 && <section><h3 className="mb-2 text-xs font-semibold">Manual verification notes</h3><ul className="space-y-2">{summary.falsePositiveNotes.map((note) => <li key={note.findingId} className="flex gap-2 text-xs leading-5 text-muted-foreground"><CircleCheck className="mt-0.5 size-3.5 shrink-0 text-low" />{note.note}</li>)}</ul></section>}
      <p className="border-t border-border pt-3 text-[10px] leading-4 text-muted-foreground">Automated findings are heuristic signals, not a substitute for a full independent security audit.</p>
    </div>
  );
}

function openAuditCitation(
  citation: AuditQaCitation,
  actions: {
    setActiveView: (view: string) => void;
    setSelectedFindingId: (id: string | null) => void;
    setSelectedSourceFile: (path: string) => void;
  },
) {
  if (citation.findingId) {
    actions.setSelectedFindingId(citation.findingId);
    actions.setActiveView("findings");
    return;
  }
  if (citation.path) {
    actions.setSelectedSourceFile(citation.path);
    actions.setActiveView("source");
  }
}

function SourcePanel({
  audit,
  activeFile: requestedFile,
  onSelectFile,
}: {
  audit: Audit;
  activeFile: string;
  onSelectFile: (path: string) => void;
}) {
  const files = audit.project?.files ?? [];
  const selected = files.find((file) => file.path === requestedFile) ?? files.find((file) => file.path.endsWith(".sol")) ?? files[0];
  if (!files.length) return <div className="border-y border-border py-12 text-center"><FileCode2 className="mx-auto size-6 text-muted-foreground" /><p className="mt-3 text-sm font-medium">No verified source available</p><p className="mt-1 text-xs text-muted-foreground">This report contains bytecode-only results.</p></div>;
  return (
    <div className="grid min-w-0 gap-4 lg:grid-cols-[220px_minmax(0,1fr)]">
      <div className="divide-y divide-border border-y border-border">{files.map((file) => <button type="button" key={file.path} onClick={() => onSelectFile(file.path)} className={cn("flex w-full items-start gap-2 px-3 py-2.5 text-left hover:bg-accent/50", file.path === selected?.path && "bg-accent")}><FileCode2 className="mt-0.5 size-3.5 shrink-0 text-primary" /><span className="break-all font-mono text-[10px] leading-4">{file.path}</span></button>)}</div>
      {selected ? <div className="min-w-0"><div className="mb-2 flex items-center gap-2 font-mono text-[10px] text-muted-foreground"><Code2 className="size-3.5" />{selected.path}</div><CodeViewer code={selected.content} maxHeight="620px" /></div> : <div className="border border-dashed border-border" />}
    </div>
  );
}

function EngineReadiness() {
  return (
    <div className="border-t border-border pt-4">
      <div className="mb-3 flex items-center justify-between"><h3 className="flex items-center gap-2 text-xs font-semibold"><Activity className="size-3.5 text-primary" /> Engine status</h3><span className="font-mono text-[9px] uppercase tracking-wider text-muted-foreground">Built-in</span></div>
      <div className="grid grid-cols-2 gap-x-4 gap-y-2">
        {[["Static analysis", "Slither · Aderyn"], ["Symbolic paths", "Mythril-class"], ["Property fuzzing", "Invariant checks"], ["Cross-chain", "LayerZero V2 · OFT"], ["Bytecode", "EVM opcodes"]].map(([label, detail]) => <div key={label} className="flex items-start gap-2"><span className="mt-1 size-1.5 shrink-0 rounded-full bg-primary" /><span><span className="block text-[10px] font-medium">{label}</span><span className="font-mono text-[9px] text-muted-foreground">{detail}</span></span></div>)}
      </div>
      <p className="mt-3 border-t border-border pt-3 text-[10px] leading-4 text-muted-foreground">Tool-compatible checks run locally in this workspace; native Slither, Mythril, and Echidna binaries are not invoked.</p>
    </div>
  );
}

function EmptyReport({ onStartDemo }: { onStartDemo: () => void }) {
  return (
    <div className="border-y border-border">
      <div className="grid min-h-[340px] content-center justify-items-start gap-5 px-5 py-10 sm:px-9">
        <div className="flex size-12 items-center justify-center border border-primary/30 bg-primary/10 text-primary"><Shield className="size-6" /></div>
        <div><p className="font-mono text-[10px] uppercase tracking-[0.15em] text-primary">Ready for analysis</p><h3 className="mt-2 font-display text-xl font-semibold">No report selected</h3><p className="mt-2 max-w-lg text-sm leading-6 text-muted-foreground">Start with a contract address, paste Solidity, or load the intentionally vulnerable sample to see findings and source evidence.</p></div>
        <Button type="button" onClick={onStartDemo}><Play className="size-4" /> Run sample audit</Button>
        <div className="grid w-full max-w-xl grid-cols-3 border-y border-border py-3 text-center">
          <div><p className="font-mono text-sm">{NETWORKS.length}</p><p className="mt-1 text-[9px] uppercase text-muted-foreground">EVM networks</p></div>
          <div className="border-x border-border"><p className="font-mono text-sm">4</p><p className="mt-1 text-[9px] uppercase text-muted-foreground">Input modes</p></div>
          <div><p className="font-mono text-sm">{SCANNERS.length}</p><p className="mt-1 text-[9px] uppercase text-muted-foreground">Engine classes</p></div>
        </div>
      </div>
    </div>
  );
}
