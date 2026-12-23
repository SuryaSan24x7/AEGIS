import { analyzeBytecode } from "./bytecode";
import { correlateFindings } from "./correlate";
import { generateAiSummary } from "./ai-summary";
import { parseProject } from "./parser";
import { SCANNERS } from "./scanners";
import { computeScore } from "./scoring";
import { getNetwork } from "./networks";
import { findReferenceDeployment } from "./references";
import type {
  Audit,
  AuditInputKind,
  Finding,
  PipelineStage,
  SourceFile,
} from "./types";

export interface PipelineRequest {
  inputKind: AuditInputKind;
  label: string;
  files: SourceFile[];
  chainId?: number;
  address?: string;
  /** scanner names to run; defaults to all */
  enabledScanners?: string[];
  fetchOnchain?: (args: {
    chainId: number;
    address: string;
  }) => Promise<import("./types").OnchainInfo>;
}

function stages(withOnchain: boolean): PipelineStage[] {
  const s: PipelineStage[] = [];
  if (withOnchain) {
    s.push(
      { id: "fetch", label: "Fetching on-chain bytecode", status: "pending" },
      { id: "source", label: "Resolving verified source (Sourcify)", status: "pending" },
    );
  }
  s.push(
    { id: "parse", label: "Parsing Solidity project", status: "pending" },
    { id: "bytecode", label: "Bytecode & opcode analysis", status: "pending" },
  );
  for (const sc of SCANNERS) {
    if (sc.kind === "bytecode-analysis") continue;
    s.push({ id: `scan:${sc.name}`, label: `${sc.name} (${sc.kind})`, status: "pending" });
  }
  s.push(
    { id: "correlate", label: "Correlating & deduplicating findings", status: "pending" },
    { id: "score", label: "Computing security score", status: "pending" },
    { id: "ai", label: "AI triage & executive summary", status: "pending" },
  );
  return s;
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function runPipeline(
  req: PipelineRequest,
  onUpdate: (audit: Audit) => void,
): Promise<Audit> {
  const withOnchain = Boolean(req.address && req.chainId && req.fetchOnchain);
  const net = req.chainId ? getNetwork(req.chainId) : undefined;
  const reference =
    req.chainId !== undefined && req.address !== undefined
      ? findReferenceDeployment(req.chainId, req.address)
      : undefined;

  const audit: Audit = {
    id: `a_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
    createdAt: Date.now(),
    inputKind: req.inputKind,
    label: req.label,
    ...(req.address === undefined ? {} : { address: req.address }),
    ...(net ? { network: { chainId: net.chainId, name: net.name, testnet: net.testnet } } : {}),
    ...(reference
      ? {
          reference: {
            id: reference.contractId,
            name: reference.name,
            protocol: reference.protocol,
            category: reference.category,
            ...(reference.eid === undefined ? {} : { eid: reference.eid }),
          },
        }
      : {}),
    status: "running",
    stages: stages(withOnchain),
    findings: [],
    scannerRuns: [],
  };

  const emit = () => onUpdate({ ...audit, stages: audit.stages.map((s) => ({ ...s })) });
  const set = (id: string, patch: Partial<PipelineStage>) => {
    const st = audit.stages.find((s) => s.id === id);
    if (st) Object.assign(st, patch);
    emit();
  };

  emit();

  try {
    let files = req.files;
    let bytecodeHex: string | undefined;

    if (req.address && req.chainId && req.fetchOnchain) {
      set("fetch", { status: "running" });
      const t0 = performance.now();
      const info = await req.fetchOnchain({ chainId: req.chainId, address: req.address });
      audit.onchain = info;
      bytecodeHex = info.bytecode;
      set("fetch", {
        status: "done",
        durationMs: Math.round(performance.now() - t0),
        detail: info.isContract
          ? `${Math.floor((info.bytecode.length - 2) / 2)} bytes of runtime code${
              info.proxy?.isProxy
                ? ` · ${info.proxy.type} proxy${
                    info.proxy.implementation ? ` → ${info.proxy.implementation}` : ""
                  }`
                : ""
            }`
          : "No code at this address (EOA)",
      });

      set("source", { status: "running" });
      const proxySource = info.verifiedSource;
      const implementationSource = info.implementationSource;
      if (proxySource?.files.length || implementationSource?.files.length) {
        const includeBoth = Boolean(proxySource && implementationSource);
        files = [
          ...(proxySource?.files.map((file) =>
            includeBoth ? { ...file, path: `proxy/${file.path}` } : file,
          ) ?? []),
          ...(implementationSource?.files.map((file) =>
            includeBoth ? { ...file, path: `implementation/${file.path}` } : file,
          ) ?? []),
        ];
        const details = [
          proxySource
            ? `${includeBoth ? "proxy: " : ""}${proxySource.contractName} (${proxySource.files.length} file(s), ${proxySource.compilerVersion ?? "unknown compiler"})`
            : null,
          implementationSource
            ? `${includeBoth ? "implementation: " : ""}${implementationSource.contractName} (${implementationSource.files.length} file(s), ${implementationSource.compilerVersion ?? "unknown compiler"})`
            : null,
        ].filter(Boolean);
        set("source", { status: "done", detail: details.join(" · ") });
      } else {
        set("source", {
          status: "skipped",
          detail: "No verified source on Sourcify — bytecode-only audit",
        });
      }
    }

    set("parse", { status: "running" });
    const parsed = parseProject(files);
    audit.project = parsed;
    set("parse", {
      status: "done",
      detail: `${parsed.contracts.length} contract(s), ${parsed.contracts.reduce(
        (n, c) => n + c.functions.length,
        0,
      )} function(s), ${parsed.totalLines} lines · ${parsed.projectType}`,
    });

    set("bytecode", { status: bytecodeHex ? "running" : "skipped" });
    if (bytecodeHex) {
      audit.bytecode = analyzeBytecode(bytecodeHex, req.address);
      set("bytecode", {
        status: "done",
        detail: `${audit.bytecode.sizeBytes} bytes · ${audit.bytecode.selectorCount} selectors · ${audit.bytecode.entityType}`,
      });
    } else {
      set("bytecode", { status: "skipped", detail: "No deployed bytecode supplied" });
    }

    const enabled = req.enabledScanners ? new Set(req.enabledScanners) : null;
    const raw: Finding[] = [];
    const input = bytecodeHex ? { files, bytecode: bytecodeHex, parsed } : { files, parsed };

    for (const sc of SCANNERS) {
      const stageId = sc.kind === "bytecode-analysis" ? "bytecode" : `scan:${sc.name}`;
      if (sc.kind === "bytecode-analysis") {
        if (!bytecodeHex) continue;
        const found = await sc.execute(input);
        raw.push(...found);
        audit.scannerRuns.push({ name: sc.name, version: sc.version, count: found.length, ms: 0 });
        continue;
      }
      if (enabled && !enabled.has(sc.name)) {
        set(stageId, { status: "skipped", detail: "Disabled in scan configuration" });
        continue;
      }
      set(stageId, { status: "running" });
      const t0 = performance.now();
      await wait(140);
      const found = await sc.execute(input);
      const ms = Math.round(performance.now() - t0);
      raw.push(...found);
      audit.scannerRuns.push({ name: sc.name, version: sc.version, count: found.length, ms });
      set(stageId, {
        status: "done",
        durationMs: ms,
        detail: `${found.length} raw finding(s)`,
      });
    }

    set("correlate", { status: "running" });
    await wait(120);
    const merged = correlateFindings(raw);
    audit.findings = merged;
    set("correlate", {
      status: "done",
      detail: `${raw.length} raw → ${merged.length} unique · ${
        merged.filter((f) => f.correlatedBy.length).length
      } cross-confirmed`,
    });

    set("score", { status: "running" });
    audit.score = computeScore(merged);
    set("score", { status: "done", detail: `${audit.score.score}/100 · grade ${audit.score.grade}` });

    set("ai", { status: "running" });
    await wait(180);
    audit.aiSummary = generateAiSummary(audit);
    set("ai", {
      status: "done",
      detail: `${audit.aiSummary.attackScenarios.length} attack scenario(s) modelled`,
    });

    audit.status = "done";
    emit();
    return audit;
  } catch (err) {
    audit.status = "error";
    audit.error = err instanceof Error ? err.message : String(err);
    const running = audit.stages.find((s) => s.status === "running");
    if (running) running.status = "error";
    emit();
    return audit;
  }
}
