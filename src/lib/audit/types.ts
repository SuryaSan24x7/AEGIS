// ─── Core platform types ────────────────────────────────────────────────────

export type Severity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational"
  | "optimization";

export type Confidence = "high" | "medium" | "low";

export type VulnCategory =
  | "access-control"
  | "reentrancy"
  | "arithmetic"
  | "oracle"
  | "defi"
  | "token"
  | "upgradeability"
  | "randomness"
  | "mev"
  | "denial-of-service"
  | "logic"
  | "code-quality"
  | "gas"
  | "centralization"
  | "cross-chain"
  | "bytecode";

export type AiVerdict =
  | "scanner-confirmed"
  | "ai-inferred"
  | "potential-issue"
  | "needs-manual-verification";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  category: VulnCategory;
  description: string;
  impact: string;
  recommendation: string;
  contract?: string | undefined;
  function?: string | undefined;
  sourceFile?: string | undefined;
  lineStart?: number | undefined;
  lineEnd?: number | undefined;
  codeSnippet?: string | undefined;
  scanner: string;
  scannerVersion: string;
  vulnerabilityClass: string;
  swc?: string | undefined;
  cwe?: string | undefined;
  references: string[];
  evidence?: string | undefined;
  aiVerdict?: AiVerdict | undefined;
  dedupKey: string;
  /** other scanners that reported the same issue */
  correlatedBy: string[];
}

// ─── Scanner plugin architecture ────────────────────────────────────────────

export type ScannerKind =
  | "static-analysis"
  | "lint"
  | "symbolic-execution"
  | "fuzzing"
  | "formal-verification"
  | "bytecode-analysis";

export interface ScannerInput {
  files: SourceFile[];
  bytecode?: string | undefined;
  parsed: ParsedProject;
}

export interface Scanner {
  name: string;
  version: string;
  kind: ScannerKind;
  /** true when this adapter executes the real external tool; false for built-in compatible detectors */
  external: boolean;
  capabilities: string[];
  supportedInputs: ("source" | "bytecode" | "ast")[];
  execute(input: ScannerInput): Promise<Finding[]>;
  healthCheck(): { ok: boolean; detail: string };
}

// ─── Source / project model ─────────────────────────────────────────────────

export interface SourceFile {
  path: string;
  content: string;
}

export type ContractKind = "contract" | "interface" | "library" | "abstract";

export interface ParsedFunction {
  name: string;
  contractName: string;
  visibility: "public" | "external" | "internal" | "private";
  mutability: "payable" | "view" | "pure" | "nonpayable";
  modifiers: string[];
  params: string;
  lineStart: number;
  lineEnd: number;
  body: string;
  file: string;
}

export interface ParsedContract {
  name: string;
  kind: ContractKind;
  inherits: string[];
  file: string;
  lineStart: number;
  lineEnd: number;
  stateVariables: { name: string; type: string; line: number }[];
  functions: ParsedFunction[];
  usesAssembly: boolean;
}

export interface ParsedProject {
  files: SourceFile[];
  pragma?: string | undefined;
  imports: string[];
  contracts: ParsedContract[];
  totalLines: number;
  projectType: "foundry" | "hardhat" | "truffle" | "brownie" | "raw-solidity";
}

// ─── Pipeline ───────────────────────────────────────────────────────────────

export type StageStatus = "pending" | "running" | "done" | "skipped" | "error";

export interface PipelineStage {
  id: string;
  label: string;
  detail?: string | undefined;
  status: StageStatus;
  durationMs?: number | undefined;
}

// ─── Bytecode analysis ──────────────────────────────────────────────────────

export interface BytecodeAnalysis {
  address?: string | undefined;
  sizeBytes: number;
  exceedsEip170: boolean;
  opcodeCount: number;
  dangerousOpcodes: { opcode: string; count: number; note: string }[];
  hasDelegatecall: boolean;
  hasSelfdestruct: boolean;
  hasCreate2: boolean;
  isMinimalProxy: boolean;
  selectorCount: number;
  entityType:
    | "eoa"
    | "contract"
    | "proxy"
    | "minimal-proxy"
    | "library"
    | "unknown";
}

export interface VerifiedContractSource {
  contractName: string;
  compilerVersion?: string | undefined;
  files: SourceFile[];
  provider: "sourcify";
}

export interface OnchainInfo {
  chainId: number;
  networkName: string;
  address: string;
  isContract: boolean;
  bytecode: string;
  proxy?: {
    isProxy: boolean;
    type?: "eip-1967-transparent" | "eip-1967-beacon" | "uups-like" | "minimal-proxy" | undefined;
    implementation?: string | undefined;
    beacon?: string | undefined;
  } | undefined;
  verifiedSource?: VerifiedContractSource | undefined;
  implementationSource?: VerifiedContractSource | undefined;
}

// ─── Score ──────────────────────────────────────────────────────────────────

export interface ScoreBreakdown {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  factors: {
    label: string;
    delta: number;
    detail: string;
  }[];
}

// ─── Audit record ───────────────────────────────────────────────────────────

export type AuditInputKind = "address" | "source" | "upload" | "demo";

export interface Audit {
  id: string;
  createdAt: number;
  inputKind: AuditInputKind;
  label: string;
  network?: { chainId: number; name: string; testnet: boolean } | undefined;
  address?: string | undefined;
  reference?: {
    id: string;
    name: string;
    protocol: string;
    category: "layerzero" | "stablecoin" | "wormhole" | "defi";
    eid?: number | undefined;
  } | undefined;
  status: "running" | "done" | "error";
  stages: PipelineStage[];
  project?: ParsedProject | undefined;
  onchain?: OnchainInfo | undefined;
  bytecode?: BytecodeAnalysis | undefined;
  findings: Finding[];
  score?: ScoreBreakdown | undefined;
  scannerRuns: { name: string; version: string; count: number; ms: number }[];
  aiSummary?: AiSummary | undefined;
  error?: string | undefined;
}

export interface AiSummary {
  executiveSummary: string;
  prioritizedFindingIds: string[];
  attackScenarios: { findingId: string; scenario: string }[];
  architecturalRisks: string[];
  falsePositiveNotes: { findingId: string; note: string }[];
  source: "ai-gateway" | "deterministic-fallback";
}
