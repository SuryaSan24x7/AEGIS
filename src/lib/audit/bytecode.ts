import type { BytecodeAnalysis } from "./types";

/**
 * Bytecode analyzer: opcode-level scan of deployed EVM bytecode.
 * Detects dangerous opcodes, EIP-170 size violations, minimal proxies (EIP-1167),
 * and approximates dispatcher surface via PUSH4 counts.
 */

const OPCODE_NAMES: Record<number, string> = {
  0xf0: "CREATE",
  0xf1: "CALL",
  0xf2: "CALLCODE",
  0xf4: "DELEGATECALL",
  0xf5: "CREATE2",
  0xfa: "STATICCALL",
  0xff: "SELFDESTRUCT",
};

const MINIMAL_PROXY_RE =
  /^0x?363d3d373d3d3d363d73([0-9a-fA-F]{40})5af43d82803e903d91602b57fd5bf3/i;

const EIP170_MAX_BYTES = 24576;

/** Returns the implementation address if the bytecode is an EIP-1167 minimal proxy. */
export function minimalProxyTarget(bytecode: string): string | null {
  const m = MINIMAL_PROXY_RE.exec(bytecode.trim());
  return m ? `0x${m[1]!.toLowerCase()}` : null;
}

export function analyzeBytecode(bytecode: string, address?: string): BytecodeAnalysis {
  const clean = bytecode.trim().toLowerCase();
  const hex = clean.startsWith("0x") ? clean.slice(2) : clean;
  const sizeBytes = Math.floor(hex.length / 2);

  const counts = new Map<string, number>();
  let opcodeCount = 0;
  let selectorCount = 0;

  let i = 0;
  while (i + 2 <= hex.length) {
    const op = parseInt(hex.slice(i, i + 2), 16);
    if (Number.isNaN(op)) break;
    opcodeCount++;
    if (op >= 0x60 && op <= 0x7f) {
      // PUSH1..PUSH32: operand bytes are data, not opcodes
      if (op === 0x63) selectorCount++; // PUSH4 ≈ function selector comparison
      i += 2 + (op - 0x5f) * 2;
      continue;
    }
    const name = OPCODE_NAMES[op];
    if (name) counts.set(name, (counts.get(name) ?? 0) + 1);
    i += 2;
  }

  const dangerous: BytecodeAnalysis["dangerousOpcodes"] = [];
  const pushDanger = (opcode: string, note: string) => {
    const count = counts.get(opcode);
    if (count) dangerous.push({ opcode, count, note });
  };
  pushDanger("DELEGATECALL", "Executes foreign code against this contract's storage");
  pushDanger("CALLCODE", "Deprecated delegate-call variant (legacy risk)");
  pushDanger("SELFDESTRUCT", "Contract can be destroyed / force-send ETH");
  pushDanger("CREATE2", "Counterfactual deployment — metamorphic contract risk");

  const minimalTarget = minimalProxyTarget(clean);
  let entityType: BytecodeAnalysis["entityType"] = "contract";
  if (sizeBytes === 0) entityType = "eoa";
  else if (minimalTarget) entityType = "minimal-proxy";
  else if (counts.has("DELEGATECALL") && sizeBytes > 0 && sizeBytes < 2500)
    entityType = "proxy";

  return {
    ...(address === undefined ? {} : { address }),
    sizeBytes,
    exceedsEip170: sizeBytes > EIP170_MAX_BYTES,
    opcodeCount,
    dangerousOpcodes: dangerous,
    hasDelegatecall: counts.has("DELEGATECALL"),
    hasSelfdestruct: counts.has("SELFDESTRUCT"),
    hasCreate2: counts.has("CREATE2"),
    isMinimalProxy: minimalTarget !== null,
    selectorCount,
    entityType,
  };
}
