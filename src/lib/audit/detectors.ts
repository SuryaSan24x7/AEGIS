import type {
  Confidence,
  Finding,
  ParsedContract,
  ParsedFunction,
  ParsedProject,
  Severity,
  VulnCategory,
} from "./types";

/**
 * Built-in detector library. Each detector inspects parsed source and emits
 * normalized findings. Rules are modeled on public detector sets from
 * Slither / Aderyn / Solhint / Mythril (SWC-mapped where applicable).
 */

let counter = 0;
function makeId() {
  return `f_${(++counter).toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

interface Rule {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  category: VulnCategory;
  vulnerabilityClass: string;
  swc?: string;
  cwe?: string;
  impact: string;
  recommendation: string;
  references: string[];
  engine: "slither" | "aderyn" | "solhint" | "mythril";
}

function finding(
  rule: Rule,
  opts: {
    description: string;
    contract?: string;
    fn?: string;
    file?: string;
    lineStart?: number;
    lineEnd?: number;
    snippet?: string;
    evidence?: string;
    severityOverride?: Severity;
    confidenceOverride?: Confidence;
  },
): Finding {
  return {
    id: makeId(),
    title: rule.title,
    severity: opts.severityOverride ?? rule.severity,
    confidence: opts.confidenceOverride ?? rule.confidence,
    category: rule.category,
    description: opts.description,
    impact: rule.impact,
    recommendation: rule.recommendation,
    ...(opts.contract === undefined ? {} : { contract: opts.contract }),
    ...(opts.fn === undefined ? {} : { function: opts.fn }),
    ...(opts.file === undefined ? {} : { sourceFile: opts.file }),
    ...(opts.lineStart === undefined ? {} : { lineStart: opts.lineStart }),
    ...((opts.lineEnd ?? opts.lineStart) === undefined
      ? {}
      : { lineEnd: opts.lineEnd ?? opts.lineStart }),
    ...(opts.snippet === undefined ? {} : { codeSnippet: opts.snippet }),
    scanner: "", // filled by the running adapter
    scannerVersion: "",
    vulnerabilityClass: rule.vulnerabilityClass,
    ...(rule.swc === undefined ? {} : { swc: rule.swc }),
    ...(rule.cwe === undefined ? {} : { cwe: rule.cwe }),
    references: rule.references,
    ...(opts.evidence === undefined ? {} : { evidence: opts.evidence }),
    dedupKey: `${rule.id}:${opts.contract ?? ""}:${opts.fn ?? ""}:${opts.lineStart ?? 0}`,
    correlatedBy: [],
  };
}

function snippetAt(content: string, line: number, span = 1): string {
  const lines = content.split("\n");
  return lines
    .slice(Math.max(0, line - 1), line - 1 + span)
    .map((l) => l.trimEnd())
    .join("\n");
}

function fileContent(project: ParsedProject, path: string): string {
  return project.files.find((f) => f.path === path)?.content ?? "";
}

function lineOfIndex(content: string, idx: number): number {
  return content.slice(0, idx).split("\n").length;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ─── Rules ──────────────────────────────────────────────────────────────────

export const RULES = {
  REENTRANCY: {
    id: "reentrancy-eth",
    title: "Reentrancy: external call before state update",
    severity: "high",
    confidence: "medium",
    category: "reentrancy",
    vulnerabilityClass: "Reentrancy (ETH transfer)",
    swc: "SWC-107",
    cwe: "CWE-841",
    impact:
      "An attacker can re-enter the function through a fallback/receive hook before state is updated, draining funds in a loop.",
    recommendation:
      "Apply checks-effects-interactions: update all state before external calls, and add a reentrancy guard (e.g. OpenZeppelin ReentrancyGuard).",
    references: ["https://swcregistry.io/docs/SWC-107"],
    engine: "slither",
  },
  REENTRANCY_NO_GUARD: {
    id: "reentrancy-no-guard",
    title: "External value call without reentrancy guard",
    severity: "medium",
    confidence: "low",
    category: "reentrancy",
    vulnerabilityClass: "Reentrancy (unguarded external call)",
    swc: "SWC-107",
    cwe: "CWE-841",
    impact:
      "Value-sending external calls expose the function to reentrant execution if callee code is attacker-controlled.",
    recommendation:
      "Add a nonReentrant modifier or ensure state is finalized before the call.",
    references: ["https://swcregistry.io/docs/SWC-107"],
    engine: "aderyn",
  },
  TX_ORIGIN: {
    id: "tx-origin",
    title: "tx.origin used for authorization",
    severity: "high",
    confidence: "high",
    category: "access-control",
    vulnerabilityClass: "Transaction Origin Authentication",
    swc: "SWC-115",
    cwe: "CWE-346",
    impact:
      "A phishing contract can trick a user into calling it, and tx.origin will still resolve to the victim — bypassing this check.",
    recommendation: "Replace tx.origin with msg.sender for authorization.",
    references: ["https://swcregistry.io/docs/SWC-115"],
    engine: "slither",
  },
  UNCHECKED_CALL: {
    id: "unchecked-lowlevel-call",
    title: "Unchecked low-level call return value",
    severity: "medium",
    confidence: "high",
    category: "logic",
    vulnerabilityClass: "Unchecked Call Return Value",
    swc: "SWC-104",
    cwe: "CWE-252",
    impact:
      "A failing external call silently continues execution, potentially leaving accounting inconsistent (e.g. marking a withdrawal paid that never happened).",
    recommendation:
      "Capture the success flag: (bool ok, ) = target.call(...); require(ok).",
    references: ["https://swcregistry.io/docs/SWC-104"],
    engine: "slither",
  },
  UNCHECKED_SEND: {
    id: "unchecked-send",
    title: "send() return value ignored",
    severity: "medium",
    confidence: "high",
    category: "logic",
    vulnerabilityClass: "Unchecked Send",
    swc: "SWC-104",
    cwe: "CWE-252",
    impact: "send() returns false on failure instead of reverting; funds may be lost or accounting corrupted.",
    recommendation: "Use call{value: ...} with a checked success flag, or a pull-payment pattern.",
    references: ["https://swcregistry.io/docs/SWC-104"],
    engine: "aderyn",
  },
  DELEGATECALL: {
    id: "controlled-delegatecall",
    title: "Delegatecall to potentially untrusted target",
    severity: "high",
    confidence: "medium",
    category: "upgradeability",
    vulnerabilityClass: "Delegatecall to Untrusted Callee",
    swc: "SWC-112",
    cwe: "CWE-829",
    impact:
      "delegatecall executes foreign code in this contract's storage context — an attacker-controlled target can overwrite any storage slot, including owner.",
    recommendation:
      "Never delegatecall user-supplied addresses. Whitelist implementation contracts.",
    references: ["https://swcregistry.io/docs/SWC-112"],
    engine: "slither",
  },
  SELFDESTRUCT: {
    id: "unprotected-selfdestruct",
    title: "selfdestruct present in contract",
    severity: "high",
    confidence: "medium",
    category: "access-control",
    vulnerabilityClass: "Unprotected Selfdestruct",
    swc: "SWC-106",
    cwe: "CWE-284",
    impact:
      "If callable by anyone (or via delegatecall), the contract can be destroyed, bricking funds and dependent contracts.",
    recommendation: "Remove selfdestruct; if required, gate it behind strict access control.",
    references: ["https://swcregistry.io/docs/SWC-106"],
    engine: "slither",
  },
  WEAK_RANDOMNESS: {
    id: "weak-randomness",
    title: "Weak on-chain randomness source",
    severity: "high",
    confidence: "high",
    category: "randomness",
    vulnerabilityClass: "Weak PRNG",
    swc: "SWC-120",
    cwe: "CWE-338",
    impact:
      "block.timestamp / blockhash / prevrandao are miner- or validator-influenceable and fully predictable to contracts; lotteries and games built on them can be exploited.",
    recommendation: "Use a commit-reveal scheme or Chainlink VRF for randomness.",
    references: ["https://swcregistry.io/docs/SWC-120"],
    engine: "slither",
  },
  TIMESTAMP_DEPENDENCE: {
    id: "timestamp-dependence",
    title: "block.timestamp used in critical logic",
    severity: "low",
    confidence: "medium",
    category: "logic",
    vulnerabilityClass: "Timestamp Dependence",
    swc: "SWC-116",
    cwe: "CWE-829",
    impact:
      "Validators can nudge timestamps by seconds; time-gated conditions can be marginally manipulated.",
    recommendation: "Avoid tight equality on block.timestamp; allow tolerance windows.",
    references: ["https://swcregistry.io/docs/SWC-116"],
    engine: "solhint",
  },
  DOS_UNBOUNDED_LOOP: {
    id: "dos-unbounded-loop",
    title: "Unbounded loop over dynamic array",
    severity: "medium",
    confidence: "medium",
    category: "denial-of-service",
    vulnerabilityClass: "DoS with Block Gas Limit",
    swc: "SWC-128",
    cwe: "CWE-400",
    impact:
      "As the array grows, the function's gas cost grows until it exceeds the block gas limit and becomes permanently uncallable — freezing funds.",
    recommendation: "Use pull-over-push payments and paginate or cap iterations.",
    references: ["https://swcregistry.io/docs/SWC-128"],
    engine: "mythril",
  },
  FLOATING_PRAGMA: {
    id: "floating-pragma",
    title: "Floating pragma (compiler version not locked)",
    severity: "informational",
    confidence: "high",
    category: "code-quality",
    vulnerabilityClass: "Floating Pragma",
    swc: "SWC-103",
    cwe: "CWE-1104",
    impact:
      "Contracts may be compiled with different compiler versions than tested, introducing untested behavior or known bugs.",
    recommendation: "Lock the pragma to one exact version, e.g. pragma solidity 0.8.24;",
    references: ["https://swcregistry.io/docs/SWC-103"],
    engine: "solhint",
  },
  OUTDATED_COMPILER: {
    id: "outdated-compiler",
    title: "Outdated Solidity compiler version",
    severity: "low",
    confidence: "high",
    category: "code-quality",
    vulnerabilityClass: "Outdated Compiler Version",
    swc: "SWC-102",
    cwe: "CWE-1104",
    impact:
      "Older compilers lack built-in overflow checks and contain known codegen bugs.",
    recommendation: "Upgrade to a recent 0.8.x compiler.",
    references: ["https://swcregistry.io/docs/SWC-102"],
    engine: "solhint",
  },
  ARITHMETIC_OVERFLOW: {
    id: "arithmetic-pre-08",
    title: "Arithmetic without overflow protection (pre-0.8 compiler)",
    severity: "high",
    confidence: "medium",
    category: "arithmetic",
    vulnerabilityClass: "Integer Overflow/Underflow",
    swc: "SWC-101",
    cwe: "CWE-190",
    impact:
      "On compilers < 0.8.0 arithmetic wraps silently; balances can be overflowed to drain contracts.",
    recommendation: "Use Solidity ≥ 0.8.0 or SafeMath for all arithmetic.",
    references: ["https://swcregistry.io/docs/SWC-101"],
    engine: "mythril",
  },
  UNCHECKED_TRANSFER: {
    id: "unchecked-erc20-transfer",
    title: "ERC20 transfer return value ignored",
    severity: "medium",
    confidence: "medium",
    category: "token",
    vulnerabilityClass: "Missing Return Value Handling",
    swc: "SWC-104",
    cwe: "CWE-252",
    impact:
      "Some ERC20 tokens (e.g. USDT-style) return false instead of reverting; the contract will treat failed transfers as successful.",
    recommendation: "Use OpenZeppelin SafeERC20.safeTransfer / safeTransferFrom.",
    references: ["https://github.com/crytic/slither/wiki/Detector-Documentation#unchecked-transfer"],
    engine: "slither",
  },
  MISSING_ACCESS_CONTROL: {
    id: "missing-access-control",
    title: "Sensitive function lacks access control",
    severity: "critical",
    confidence: "medium",
    category: "access-control",
    vulnerabilityClass: "Missing Access Control on Privileged Function",
    swc: "SWC-105",
    cwe: "CWE-284",
    impact:
      "Anyone can call this privileged function — mint tokens, withdraw funds, change owners, or seize control.",
    recommendation:
      "Add an onlyOwner/onlyRole modifier or an inline require(msg.sender == owner).",
    references: ["https://swcregistry.io/docs/SWC-105"],
    engine: "slither",
  },
  UNPROTECTED_INITIALIZER: {
    id: "unprotected-initializer",
    title: "Unprotected initializer on upgradeable pattern",
    severity: "high",
    confidence: "medium",
    category: "upgradeability",
    vulnerabilityClass: "Unprotected Initialization",
    swc: "SWC-118",
    cwe: "CWE-665",
    impact:
      "An attacker can call the initializer on the implementation contract and take ownership, then upgrade or selfdestruct.",
    recommendation: "Use OpenZeppelin's initializer modifier and disable initializers in the constructor (_disableInitializers).",
    references: ["https://swcregistry.io/docs/SWC-118"],
    engine: "aderyn",
  },
  MISSING_ZERO_CHECK: {
    id: "missing-zero-address-check",
    title: "Address parameter set without zero-address validation",
    severity: "low",
    confidence: "medium",
    category: "logic",
    vulnerabilityClass: "Missing Zero-Address Validation",
    cwe: "CWE-20",
    impact:
      "Setting a critical address to 0x0 can permanently brick functionality or burn tokens.",
    recommendation: "require(newAddr != address(0)) before assignment.",
    references: ["https://github.com/crytic/aderyn"],
    engine: "aderyn",
  },
  FRONTRUN_APPROVE: {
    id: "erc20-approve-frontrun",
    title: "ERC20 approve() front-running race",
    severity: "low",
    confidence: "medium",
    category: "mev",
    vulnerabilityClass: "Transaction Order Dependence (approve race)",
    swc: "SWC-114",
    cwe: "CWE-362",
    impact:
      "Changing an allowance from N to M lets a spender front-run and spend both N and M.",
    recommendation: "Provide/use increaseAllowance and decreaseAllowance.",
    references: ["https://swcregistry.io/docs/SWC-114"],
    engine: "mythril",
  },
  LOCKED_ETHER: {
    id: "locked-ether",
    title: "Contract can receive ETH but has no withdrawal path",
    severity: "medium",
    confidence: "medium",
    category: "denial-of-service",
    vulnerabilityClass: "Locked Ether",
    cwe: "CWE-771",
    impact: "ETH sent to this contract can never be recovered.",
    recommendation: "Add an owner-gated withdraw function or remove payable.",
    references: ["https://github.com/crytic/slither/wiki/Detector-Documentation#contracts-that-lock-ether"],
    engine: "slither",
  },
  ORACLE_SPOT_PRICE: {
    id: "oracle-spot-price",
    title: "Spot price from on-chain reserves used as oracle",
    severity: "high",
    confidence: "low",
    category: "oracle",
    vulnerabilityClass: "Oracle Price Manipulation",
    cwe: "CWE-345",
    impact:
      "AMM reserves can be skewed within a single transaction via flash loans; pricing from getReserves/balanceOf is manipulable.",
    recommendation: "Use a manipulation-resistant oracle (Chainlink, TWAP with sufficient window).",
    references: ["https://owasp.org/www-project-smart-contract-top-10/"],
    engine: "mythril",
  },
  HARDCODED_ADDRESS: {
    id: "hardcoded-address",
    title: "Hardcoded address literal",
    severity: "informational",
    confidence: "high",
    category: "centralization",
    vulnerabilityClass: "Hardcoded Address",
    cwe: "CWE-547",
    impact: "Hardcoded addresses reduce upgradeability and can embed trusted third parties.",
    recommendation: "Pass addresses via constructor/initializer and validate them.",
    references: [],
    engine: "aderyn",
  },
  MISSING_EVENTS: {
    id: "missing-events",
    title: "State-changing privileged function emits no event",
    severity: "informational",
    confidence: "medium",
    category: "code-quality",
    vulnerabilityClass: "Missing Event Emission",
    cwe: "CWE-778",
    impact: "Off-chain monitoring cannot observe critical parameter changes.",
    recommendation: "Emit events for all privileged state changes.",
    references: [],
    engine: "solhint",
  },
  PUBLIC_COULD_BE_EXTERNAL: {
    id: "public-could-be-external",
    title: "public function never called internally — could be external",
    severity: "optimization",
    confidence: "high",
    category: "gas",
    vulnerabilityClass: "Gas: external visibility",
    cwe: "CWE-1044",
    impact: "public functions copy calldata to memory, costing more gas than external.",
    recommendation: "Change visibility to external.",
    references: [],
    engine: "solhint",
  },
  UNUSED_STATE_VAR: {
    id: "unused-state-variable",
    title: "State variable is never read",
    severity: "optimization",
    confidence: "medium",
    category: "code-quality",
    vulnerabilityClass: "Unused State Variable",
    cwe: "CWE-563",
    impact: "Dead state wastes deployment gas and obscures intent.",
    recommendation: "Remove or use the variable.",
    references: [],
    engine: "aderyn",
  },
  DIVIDE_BEFORE_MULTIPLY: {
    id: "divide-before-multiply",
    title: "Division before multiplication — precision loss",
    severity: "low",
    confidence: "medium",
    category: "arithmetic",
    vulnerabilityClass: "Precision Loss",
    cwe: "CWE-682",
    impact: "Solidity truncates integer division; dividing first can zero-out results or lose precision.",
    recommendation: "Multiply before dividing, or use fixed-point math.",
    references: [],
    engine: "slither",
  },
  CENTRALIZATION_RISK: {
    id: "centralization-risk",
    title: "Owner can unilaterally control user funds / protocol state",
    severity: "informational",
    confidence: "high",
    category: "centralization",
    vulnerabilityClass: "Centralization Risk",
    cwe: "CWE-284",
    impact:
      "A compromised or malicious owner key can pause, mint, upgrade, or drain — users must trust a single key.",
    recommendation: "Use multisig + timelock for privileged actions; document trust assumptions.",
    references: [],
    engine: "aderyn",
  },
  STORAGE_COLLISION_RISK: {
    id: "delegatecall-storage-risk",
    title: "Delegatecall/proxy without storage layout validation",
    severity: "medium",
    confidence: "low",
    category: "upgradeability",
    vulnerabilityClass: "Storage Collision Risk",
    swc: "SWC-124",
    cwe: "CWE-665",
    impact:
      "Mismatched storage layouts between proxy and implementation silently corrupt state.",
    recommendation: "Use EIP-1967 slots and storage gaps; verify layout compatibility on every upgrade.",
    references: ["https://swcregistry.io/docs/SWC-124"],
    engine: "slither",
  },
  MISSING_DISABLE_INITIALIZERS: {
    id: "missing-disable-initializers",
    title: "Upgradeable implementation does not lock its initializers",
    severity: "high",
    confidence: "medium",
    category: "upgradeability",
    vulnerabilityClass: "Uninitialized Implementation",
    swc: "SWC-118",
    cwe: "CWE-665",
    impact:
      "The implementation can be initialized directly, allowing an attacker to take ownership or alter logic that the proxy team assumed was locked.",
    recommendation:
      "Add a constructor to the implementation that calls _disableInitializers(), while leaving proxy initialization to initializer functions.",
    references: ["https://docs.openzeppelin.com/upgrades-plugins/writing-upgradeable#initializing_the_implementation_contract"],
    engine: "aderyn",
  },
  MISSING_STORAGE_GAP: {
    id: "missing-storage-gap",
    title: "Upgradeable base contract has no storage gap",
    severity: "medium",
    confidence: "low",
    category: "upgradeability",
    vulnerabilityClass: "Upgrade Storage Layout Risk",
    swc: "SWC-124",
    cwe: "CWE-665",
    impact:
      "Adding variables to a base implementation without reserved gap space can shift child storage slots and corrupt proxy state after an upgrade.",
    recommendation:
      "Reserve a uint256 private __gap array in upgradeable base contracts and reduce its length when adding variables; compare layouts before every upgrade.",
    references: ["https://docs.openzeppelin.com/upgrades-plugins/writing-upgradeable#storage-gaps"],
    engine: "aderyn",
  },
  ASSEMBLY_USAGE: {
    id: "assembly-usage",
    title: "Inline assembly usage",
    severity: "informational",
    confidence: "high",
    category: "code-quality",
    vulnerabilityClass: "Assembly Usage",
    cwe: "CWE-1104",
    impact: "Assembly bypasses Solidity safety checks and is error-prone.",
    recommendation: "Minimize assembly; document and audit every block.",
    references: [],
    engine: "solhint",
  },
} satisfies Record<string, Rule>;

export type RuleId = keyof typeof RULES;

// ─── Detector pass ──────────────────────────────────────────────────────────

const SENSITIVE_NAME_RE =
  /^(withdraw|withdrawAll|emergencyWithdraw|mint|burn|burnFrom|pause|unpause|setOwner|transferOwnership|upgrade|upgradeTo|upgradeToAndCall|setFee|setPrice|setOracle|setMinter|addMinter|blacklist|setAdmin|initialize|init|sweep|rescueTokens|setImplementation|selfdestruct|destroy|kill)$/i;

const ACCESS_MODIFIERS = /onlyOwner|onlyAdmin|onlyRole|onlyMinter|onlyGovernance|requiresAuth|auth|restricted|onlyDao|onlyManager|onlyOperator|initializer/i;

function hasInlineOwnerCheck(fn: ParsedFunction): boolean {
  return /require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*!=/.test(fn.body);
}

function hasAccessControl(fn: ParsedFunction): boolean {
  return (
    fn.modifiers.some((m) => ACCESS_MODIFIERS.test(m)) || hasInlineOwnerCheck(fn)
  );
}

export function runDetectors(
  project: ParsedProject,
  enabledEngines?: Set<string>,
): Finding[] {
  const out: Finding[] = [];
  const engines = enabledEngines ?? new Set(["slither", "aderyn", "solhint", "mythril"]);
  const allow = (r: Rule) => engines.has(r.engine);

  const pre08 = (() => {
    if (!project.pragma) return false;
    const m = /0\.(\d+)\./.exec(project.pragma);
    return m?.[1] !== undefined ? parseInt(m[1], 10) < 8 : false;
  })();

  // File-level rules
  for (const file of project.files) {
    if (!file.path.endsWith(".sol")) continue;
    const content = file.content;

    if (allow(RULES.FLOATING_PRAGMA) && /pragma\s+solidity\s+[\^~><]/.test(content)) {
      const ln = lineOfIndex(content, content.search(/pragma\s+solidity/));
      out.push(
        finding(RULES.FLOATING_PRAGMA, {
          description: `File ${file.path} uses a floating pragma ("${project.pragma ?? "^..."}"). The contract may compile with a different version than it was tested with.`,
          file: file.path,
          lineStart: ln,
          snippet: snippetAt(content, ln),
        }),
      );
    }
    if (allow(RULES.OUTDATED_COMPILER) && pre08) {
      const ln = lineOfIndex(content, content.search(/pragma\s+solidity/));
      out.push(
        finding(RULES.OUTDATED_COMPILER, {
          description: `Pragma "${project.pragma}" targets Solidity < 0.8.0, which lacks built-in overflow/underflow checks and contains known compiler bugs.`,
          file: file.path,
          lineStart: ln,
          snippet: snippetAt(content, ln),
        }),
      );
    }
    if (allow(RULES.HARDCODED_ADDRESS)) {
      for (const m of content.matchAll(/0x[a-fA-F0-9]{40}/g)) {
        const ln = lineOfIndex(content, m.index!);
        out.push(
          finding(RULES.HARDCODED_ADDRESS, {
            description: `Hardcoded address ${m[0].slice(0, 10)}…${m[0].slice(-6)} embedded in source.`,
            file: file.path,
            lineStart: ln,
            snippet: snippetAt(content, ln),
          }),
        );
      }
    }
  }

  // Contract-level + function-level rules
  for (const c of project.contracts) {
    if (c.kind === "interface") continue;
    const content = fileContent(project, c.file);

    if (allow(RULES.ASSEMBLY_USAGE) && c.usesAssembly) {
      out.push(
        finding(RULES.ASSEMBLY_USAGE, {
          description: `Contract ${c.name} uses inline assembly, bypassing Solidity's safety checks.`,
          contract: c.name,
          file: c.file,
          lineStart: c.lineStart,
        }),
      );
    }

    const hasInitializer = c.functions.some((fn) => /^(initialize|init)$/i.test(fn.name));
    const isUups = c.inherits.some((parent) => /UUPSUpgradeable/i.test(parent));
    if (
      allow(RULES.MISSING_DISABLE_INITIALIZERS) &&
      (hasInitializer || isUups) &&
      !c.functions.some(
        (fn) => fn.name === "constructor" && /_disableInitializers\s*\(/.test(fn.body),
      )
    ) {
      out.push(
        finding(RULES.MISSING_DISABLE_INITIALIZERS, {
          description: `${c.name} is an upgradeable implementation but no constructor calls _disableInitializers(). The deployed logic contract remains directly initializable.`,
          contract: c.name,
          file: c.file,
          lineStart: c.lineStart,
        }),
      );
    }

    if (
      allow(RULES.MISSING_STORAGE_GAP) &&
      c.kind === "abstract" &&
      c.stateVariables.length > 0 &&
      /Upgradeable|Initializable|Base/i.test(`${c.name} ${c.inherits.join(" ")}`) &&
      !c.stateVariables.some((variable) => /__gap/i.test(variable.name))
    ) {
      out.push(
        finding(RULES.MISSING_STORAGE_GAP, {
          description: `Abstract upgradeable contract ${c.name} declares ${c.stateVariables.length} state variable(s) without reserving a storage gap for future versions.`,
          contract: c.name,
          file: c.file,
          lineStart: c.lineStart,
        }),
      );
    }

    // unused state variables
    if (allow(RULES.UNUSED_STATE_VAR)) {
      const whole = content;
      for (const sv of c.stateVariables) {
        const uses = whole.match(new RegExp(`\\b${sv.name}\\b`, "g"));
        if (uses && uses.length <= 1) {
          out.push(
            finding(RULES.UNUSED_STATE_VAR, {
              description: `State variable "${sv.name}" (${sv.type}) is declared but never read.`,
              contract: c.name,
              file: c.file,
              lineStart: sv.line,
              snippet: snippetAt(content, sv.line),
            }),
          );
        }
      }
    }

    // locked ether: payable functions but no transfer/call out
    if (allow(RULES.LOCKED_ETHER)) {
      const hasPayable = c.functions.some((f) => f.mutability === "payable");
      const allBodies = c.functions.map((f) => f.body).join("\n");
      const hasOutflow =
        /\.call\s*\{[^}]*value|\.transfer\s*\(|\.send\s*\(|selfdestruct/.test(allBodies);
      if (hasPayable && !hasOutflow) {
        out.push(
          finding(RULES.LOCKED_ETHER, {
            description: `Contract ${c.name} accepts ETH (payable) but no function can move ETH out. Funds sent here are permanently locked.`,
            contract: c.name,
            file: c.file,
            lineStart: c.lineStart,
          }),
        );
      }
    }

    // centralization: privileged functions that can drain/mint/pause/upgrade
    if (allow(RULES.CENTRALIZATION_RISK)) {
      const privileged = c.functions.filter(
        (f) =>
          (f.visibility === "public" || f.visibility === "external") &&
          hasAccessControl(f) &&
          /withdraw|mint|pause|upgrade|sweep|rescue|setFee|blacklist/i.test(f.name),
      );
      if (privileged.length >= 1 && /withdraw|upgrade|sweep|mint/i.test(privileged.map((p) => p.name).join(","))) {
        out.push(
          finding(RULES.CENTRALIZATION_RISK, {
            description: `Contract ${c.name} concentrates critical powers (${privileged
              .map((p) => p.name)
              .slice(0, 5)
              .join(", ")}) behind a single privileged account. A compromised key means total loss.`,
            contract: c.name,
            file: c.file,
            lineStart: c.lineStart,
          }),
        );
      }
    }

    for (const fn of c.functions) {
      const body = fn.body;
      const isExternalLike = fn.visibility === "public" || fn.visibility === "external";

      // ── reentrancy: external value call before state write ──
      const callIdx = body.search(/\.call\s*\{[^}]*value\s*:|\.call\s*\([^)]*\)/);
      if (callIdx >= 0 && (allow(RULES.REENTRANCY) || allow(RULES.REENTRANCY_NO_GUARD))) {
        const afterCall = body.slice(callIdx);
        const stateWriteAfter = /^\s*[A-Za-z_][A-Za-z0-9_\[\]\.]*\s*(?:[-+*/|&^]?=|--|\+\+)/m.test(
          afterCall.slice(afterCall.indexOf("\n") + 1),
        );
        const guarded = fn.modifiers.some((m) => /nonReentrant|lock|mutex/i.test(m));
        const fnLine = fn.lineStart;
        const callLine = fnLine + body.slice(0, callIdx).split("\n").length - 1;

        if (stateWriteAfter && !guarded && allow(RULES.REENTRANCY)) {
          out.push(
            finding(RULES.REENTRANCY, {
              description: `In ${c.name}.${fn.name}(), an external call transfers value BEFORE state is updated. An attacker's fallback function can re-enter and repeat the call with stale state.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: callLine,
              lineEnd: fn.lineEnd,
              snippet: snippetAt(content, callLine, 3),
              evidence: "external call precedes state write; no reentrancy guard",
              confidenceOverride: "high",
            }),
          );
        } else if (!guarded && isExternalLike && allow(RULES.REENTRANCY_NO_GUARD)) {
          out.push(
            finding(RULES.REENTRANCY_NO_GUARD, {
              description: `${c.name}.${fn.name}() performs an external call without a reentrancy guard. Even with correct ordering, callbacks can observe intermediate state (read-only reentrancy).`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: callLine,
              snippet: snippetAt(content, callLine, 2),
            }),
          );
        }
      }

      // ── unchecked low-level calls ──
      if (allow(RULES.UNCHECKED_CALL)) {
        for (const m of body.matchAll(/[^\n;]*\.(call|delegatecall)\s*(\{[^}]*\})?\s*\([^;]*\)\s*;/g)) {
          const stmt = m[0];
          const checked =
            /\(bool|bool\s+\w+\s*,?\s*\)|require\s*\(|if\s*\(|success|assert\s*\(/.test(stmt) ||
            /=\s*$/.test(body.slice(Math.max(0, m.index! - 60), m.index!).trim());
          if (!checked) {
            const ln = fn.lineStart + body.slice(0, m.index).split("\n").length - 1;
            out.push(
              finding(RULES.UNCHECKED_CALL, {
                description: `Return value of a low-level ${m[1]} in ${c.name}.${fn.name}() is ignored. A failed call will not revert.`,
                contract: c.name,
                fn: fn.name,
                file: fn.file,
                lineStart: ln,
                snippet: snippetAt(content, ln),
              }),
            );
          }
        }
      }

      // ── unchecked send ──
      if (allow(RULES.UNCHECKED_SEND)) {
        for (const m of body.matchAll(/\.send\s*\([^)]*\)\s*;/g)) {
          const stmtLine = body.slice(0, m.index).split("\n").length;
          const fullLine = body.split("\n")[stmtLine - 1] ?? "";
          if (!/require|if\s*\(|=\s*[^=]/.test(fullLine)) {
            const ln = fn.lineStart + stmtLine - 1;
            out.push(
              finding(RULES.UNCHECKED_SEND, {
                description: `send() return value not checked in ${c.name}.${fn.name}().`,
                contract: c.name,
                fn: fn.name,
                file: fn.file,
                lineStart: ln,
                snippet: snippetAt(content, ln),
              }),
            );
          }
        }
      }

      // ── unchecked ERC20 transfer ──
      if (allow(RULES.UNCHECKED_TRANSFER)) {
        for (const m of body.matchAll(/\.(transfer|transferFrom)\s*\([^;]*\)\s*;/g)) {
          const stmtLine = body.slice(0, m.index).split("\n").length;
          const fullLine = body.split("\n")[stmtLine - 1] ?? "";
          // heuristic: `.transfer(` on an IERC20-ish var, not native address payable
          if (/require|if\s*\(|bool|safe/i.test(fullLine)) continue;
          const ln = fn.lineStart + stmtLine - 1;
          out.push(
            finding(RULES.UNCHECKED_TRANSFER, {
              description: `Token ${m[1]} in ${c.name}.${fn.name}() does not check the return value. Non-compliant ERC20 tokens return false instead of reverting.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln),
              confidenceOverride: "low",
            }),
          );
        }
      }

      // ── tx.origin ──
      if (allow(RULES.TX_ORIGIN) && /tx\.origin/.test(body)) {
        const idx = body.search(/tx\.origin/);
        const ln = fn.lineStart + body.slice(0, idx).split("\n").length - 1;
        out.push(
          finding(RULES.TX_ORIGIN, {
            description: `${c.name}.${fn.name}() authorizes using tx.origin. This is vulnerable to phishing-style intermediary contracts.`,
            contract: c.name,
            fn: fn.name,
            file: fn.file,
            lineStart: ln,
            snippet: snippetAt(content, ln),
          }),
        );
      }

      // ── delegatecall ──
      if (/\.delegatecall\s*\(/.test(body)) {
        if (allow(RULES.DELEGATECALL)) {
          const idx = body.search(/\.delegatecall\s*\(/);
          const ln = fn.lineStart + body.slice(0, idx).split("\n").length - 1;
          const targetIsParam = new RegExp(
            `(${fn.params
              .split(",")
              .map((p) => p.trim().split(/\s+/).pop())
              .filter(Boolean)
              .map((p) => p!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
              .join("|")})\\s*\\.delegatecall`,
          ).test(body);
          out.push(
            finding(RULES.DELEGATECALL, {
              description: `${c.name}.${fn.name}() executes delegatecall${targetIsParam ? " to a caller-supplied address" : ""}. Delegatecall runs foreign code against this contract's storage and balance.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln),
              severityOverride: targetIsParam ? "critical" : "high",
              confidenceOverride: targetIsParam ? "high" : "medium",
            }),
          );
        }
        if (allow(RULES.STORAGE_COLLISION_RISK)) {
          out.push(
            finding(RULES.STORAGE_COLLISION_RISK, {
              description: `${c.name} uses delegatecall without visible storage-layout validation. Proxy/implementation layout mismatches corrupt state silently.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: fn.lineStart,
            }),
          );
        }
      }

      // ── selfdestruct ──
      if (allow(RULES.SELFDESTRUCT) && /selfdestruct\s*\(/.test(body)) {
        const idx = body.search(/selfdestruct\s*\(/);
        const ln = fn.lineStart + body.slice(0, idx).split("\n").length - 1;
        const protectedFn = hasAccessControl(fn);
        out.push(
          finding(RULES.SELFDESTRUCT, {
            description: `${c.name}.${fn.name}() calls selfdestruct ${protectedFn ? "(access-controlled)" : "with NO access control — anyone can destroy the contract"}.`,
            contract: c.name,
            fn: fn.name,
            file: fn.file,
            lineStart: ln,
            snippet: snippetAt(content, ln),
            severityOverride: protectedFn ? "low" : "critical",
            confidenceOverride: protectedFn ? "medium" : "high",
          }),
        );
      }

      // ── weak randomness ──
      if (allow(RULES.WEAK_RANDOMNESS)) {
        const randRe =
          /(keccak256\s*\([^)]*(block\.(timestamp|difficulty|prevrandao|coinbase|number)|blockhash)[^)]*\)|(block\.(timestamp|difficulty|prevrandao)|blockhash\s*\([^)]*\))\s*%)/;
        const m = randRe.exec(body);
        if (m && /random|winner|lottery|raffle|pick|draw|seed|rand/i.test(fn.name + body)) {
          const ln = fn.lineStart + body.slice(0, m.index).split("\n").length - 1;
          out.push(
            finding(RULES.WEAK_RANDOMNESS, {
              description: `${c.name}.${fn.name}() derives randomness from ${/blockhash/.test(m[0]) ? "blockhash" : "block properties"}. Validators and calling contracts can predict or influence the result.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln),
            }),
          );
        }
      }

      // ── timestamp dependence ──
      if (allow(RULES.TIMESTAMP_DEPENDENCE)) {
        const m = /block\.timestamp\s*(==|<=|>=|<|>)/.exec(body);
        if (m && /require|if\s*\(/.test(body.slice(Math.max(0, m.index - 80), m.index + 80))) {
          const ln = fn.lineStart + body.slice(0, m.index).split("\n").length - 1;
          out.push(
            finding(RULES.TIMESTAMP_DEPENDENCE, {
              description: `${c.name}.${fn.name}() gates logic on block.timestamp comparisons; validators can shift timestamps within a small window.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln),
            }),
          );
        }
      }

      // ── unbounded loops ──
      if (allow(RULES.DOS_UNBOUNDED_LOOP)) {
        const loopRe = /for\s*\([^;]*;\s*[A-Za-z_][\w]*\s*<\s*([A-Za-z_][\w]*(?:\.\w+)?\.length)\s*;/g;
        let lm: RegExpExecArray | null;
        while ((lm = loopRe.exec(body))) {
          const ln = fn.lineStart + body.slice(0, lm.index).split("\n").length - 1;
          const loopBody = body.slice(lm.index, lm.index + 400);
          const writesOrCalls = /\.call|\.transfer|\.send|=\s*[^=]|push\s*\(/.test(loopBody);
          out.push(
            finding(RULES.DOS_UNBOUNDED_LOOP, {
              description: `${c.name}.${fn.name}() iterates over the dynamic array "${lm[1]}"${writesOrCalls ? " while performing state changes / external calls" : ""}. Growth of the array can push gas cost past the block limit, permanently bricking the function.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln, 2),
              severityOverride: writesOrCalls ? "medium" : "low",
            }),
          );
        }
      }

      // ── missing access control on sensitive names ──
      if (
        allow(RULES.MISSING_ACCESS_CONTROL) &&
        isExternalLike &&
        SENSITIVE_NAME_RE.test(fn.name) &&
        !hasAccessControl(fn) &&
        !/^init/i.test(fn.name)
      ) {
        out.push(
          finding(RULES.MISSING_ACCESS_CONTROL, {
            description: `${c.name}.${fn.name}() is ${fn.visibility} and named like a privileged operation, but has no access-control modifier or owner check. Any account can invoke it.`,
            contract: c.name,
            fn: fn.name,
            file: fn.file,
            lineStart: fn.lineStart,
            snippet: snippetAt(content, fn.lineStart),
            confidenceOverride: "medium",
          }),
        );
      }

      // ── unprotected initializer ──
      if (
        allow(RULES.UNPROTECTED_INITIALIZER) &&
        /^(initialize|init)$/i.test(fn.name) &&
        isExternalLike &&
        !fn.modifiers.some((m) => /initializer|onlyOwner|reinitializer/i.test(m)) &&
        !hasInlineOwnerCheck(fn)
      ) {
        out.push(
          finding(RULES.UNPROTECTED_INITIALIZER, {
            description: `${c.name}.${fn.name}() looks like a proxy initializer but has no initializer/onlyOwner guard. Anyone can reinitialize and take control.`,
            contract: c.name,
            fn: fn.name,
            file: fn.file,
            lineStart: fn.lineStart,
            snippet: snippetAt(content, fn.lineStart),
          }),
        );
      }

      // ── zero-address checks ──
      if (allow(RULES.MISSING_ZERO_CHECK)) {
        const addrParams = fn.params
          .split(",")
          .map((p) => p.trim())
          .filter((p) => /^address\s/.test(p))
          .map((p) => p.split(/\s+/).pop()!)
          .filter(Boolean);
        for (const p of addrParams) {
          const param = escapeRegExp(p);
          const assigned = new RegExp(`\\b\\w+\\s*=\\s*${param}\\s*;`).test(body);
          const checked =
            new RegExp(`${param}\\s*!=\\s*address\\s*\\(\\s*0\\s*\\)`).test(body) ||
            new RegExp(`${param}\\s*==\\s*address\\s*\\(\\s*0\\s*\\)`).test(body);
          if (assigned && !checked) {
            out.push(
              finding(RULES.MISSING_ZERO_CHECK, {
                description: `${c.name}.${fn.name}() stores address parameter "${p}" without validating it is not the zero address.`,
                contract: c.name,
                fn: fn.name,
                file: fn.file,
                lineStart: fn.lineStart,
              }),
            );
          }
        }
      }

      // ── approve front-running ──
      if (allow(RULES.FRONTRUN_APPROVE) && fn.name === "approve" && isExternalLike) {
        const hasSafe =
          /increaseAllowance|decreaseAllowance/.test(
            c.functions.map((f) => f.name).join(" "),
          );
        if (!hasSafe) {
          out.push(
            finding(RULES.FRONTRUN_APPROVE, {
              description: `${c.name}.approve() allows changing a non-zero allowance directly; a spender can front-run the change and spend both the old and new allowance.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: fn.lineStart,
              snippet: snippetAt(content, fn.lineStart),
            }),
          );
        }
      }

      // ── arithmetic overflow (pre-0.8) ──
      if (allow(RULES.ARITHMETIC_OVERFLOW) && pre08) {
        const hasMath = /[a-zA-Z0-9_\)\]]\s*[-+*]\s*[a-zA-Z0-9_\(\[]/.test(body);
        const hasSafeMath = /SafeMath|\.add\(|\.sub\(|\.mul\(/.test(body);
        if (hasMath && !hasSafeMath) {
          out.push(
            finding(RULES.ARITHMETIC_OVERFLOW, {
              description: `${c.name}.${fn.name}() performs raw arithmetic under Solidity ${project.pragma} without SafeMath. Over/underflow wraps silently.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: fn.lineStart,
            }),
          );
        }
      }

      // ── oracle spot price ──
      if (allow(RULES.ORACLE_SPOT_PRICE)) {
        const m = /getReserves\s*\(|\.balanceOf\s*\(address\s*\(this/.exec(body);
        if (m && /price|amount|rate|quote|swap|liquidity/i.test(fn.name + body)) {
          const ln = fn.lineStart + body.slice(0, m.index).split("\n").length - 1;
          out.push(
            finding(RULES.ORACLE_SPOT_PRICE, {
              description: `${c.name}.${fn.name}() appears to price assets from instantaneous pool reserves/balances, which a flash-loan-funded trade can skew within one transaction.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln),
            }),
          );
        }
      }

      // ── missing events on privileged setters ──
      if (
        allow(RULES.MISSING_EVENTS) &&
        isExternalLike &&
        hasAccessControl(fn) &&
        /^set[A-Z]/.test(fn.name) &&
        !/\bemit\s/.test(body)
      ) {
        out.push(
          finding(RULES.MISSING_EVENTS, {
            description: `Privileged setter ${c.name}.${fn.name}() changes protocol parameters without emitting an event.`,
            contract: c.name,
            fn: fn.name,
            file: fn.file,
            lineStart: fn.lineStart,
          }),
        );
      }

      // ── divide before multiply ──
      if (allow(RULES.DIVIDE_BEFORE_MULTIPLY)) {
        const m = /[a-zA-Z0-9_\)\]]\s*\/\s*[a-zA-Z0-9_\(\[][^;\n]*\*/.exec(body);
        if (m) {
          const ln = fn.lineStart + body.slice(0, m.index).split("\n").length - 1;
          out.push(
            finding(RULES.DIVIDE_BEFORE_MULTIPLY, {
              description: `${c.name}.${fn.name}() divides before multiplying in one expression, truncating precision.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: ln,
              snippet: snippetAt(content, ln),
            }),
          );
        }
      }

      // ── public could be external ──
      if (allow(RULES.PUBLIC_COULD_BE_EXTERNAL) && fn.visibility === "public") {
        const calledInternally = new RegExp(`\\b${fn.name}\\s*\\(`).test(
          c.functions
            .filter((f) => f.name !== fn.name)
            .map((f) => f.body)
            .join("\n"),
        );
        if (!calledInternally && fn.name !== "constructor") {
          out.push(
            finding(RULES.PUBLIC_COULD_BE_EXTERNAL, {
              description: `${c.name}.${fn.name}() is public but never called internally — external visibility saves gas.`,
              contract: c.name,
              fn: fn.name,
              file: fn.file,
              lineStart: fn.lineStart,
            }),
          );
        }
      }
    }
  }

  return out;
}
