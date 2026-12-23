import type {
  ContractKind,
  ParsedContract,
  ParsedFunction,
  ParsedProject,
  SourceFile,
} from "./types";

/**
 * Lightweight Solidity source parser. Not a full AST — extracts the structural
 * facts the detectors need: contracts, functions (with bodies + line ranges),
 * inheritance, imports, pragma, state variables.
 */

function lineOf(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

/** strip comments and string literals (preserving length/line numbers) */
export function stripComments(code: string): string {
  let out = "";
  let i = 0;
  const n = code.length;
  while (i < n) {
    const c = code[i];
    const next = code[i + 1];
    if (c === "/" && next === "/") {
      while (i < n && code[i] !== "\n") {
        out += " ";
        i++;
      }
    } else if (c === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < n && !(code[i] === "*" && code[i + 1] === "/")) {
        out += code[i] === "\n" ? "\n" : " ";
        i++;
      }
      out += "  ";
      i += 2;
    } else if (c === '"' || c === "'") {
      const quote = c;
      out += quote;
      i++;
      while (i < n && code[i] !== quote) {
        out += code[i] === "\n" ? "\n" : code[i] === "\\" ? "\\\\" : "·";
        if (code[i] === "\\") i++;
        i++;
      }
      out += quote;
      i++;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

function findMatchingBrace(code: string, openIdx: number): number {
  let depth = 0;
  for (let i = openIdx; i < code.length; i++) {
    const c = code[i];
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return code.length - 1;
}

const CONTRACT_RE =
  /\b(abstract\s+contract|contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:is\s+([^\{]+))?\{/g;

const FUNCTION_RE =
  /\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)?\s*\(([^)]*)\)\s*((?:[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*)*?)(?:returns\s*\([^)]*\)\s*)?(\{|;)/g;

function parseFunction(
  name: string,
  params: string,
  modifierStr: string,
  bodyStart: number,
  hasBody: boolean,
  clean: string,
  original: string,
  file: string,
  contractName: string,
): ParsedFunction | null {
  const tokens = modifierStr.trim().split(/\s+/).filter(Boolean);
  let visibility: ParsedFunction["visibility"] = "internal";
  let mutability: ParsedFunction["mutability"] = "nonpayable";
  const modifiers: string[] = [];
  for (const t of tokens) {
    if (["public", "external", "internal", "private"].includes(t))
      visibility = t as ParsedFunction["visibility"];
    else if (t === "payable") mutability = "payable";
    else if (t === "view") mutability = "view";
    else if (t === "pure") mutability = "pure";
    else if (!["virtual", "override", "immutable"].includes(t))
      modifiers.push(t.replace(/\(.*/, ""));
  }
  let body = "";
  let lineEnd = lineOf(original, bodyStart);
  if (hasBody) {
    const close = findMatchingBrace(clean, bodyStart);
    body = original.slice(bodyStart + 1, close);
    lineEnd = lineOf(original, close);
  }
  return {
    name: name || "(fallback)",
    contractName,
    visibility,
    mutability,
    modifiers,
    params,
    lineStart: lineOf(original, bodyStart),
    lineEnd,
    body,
    file,
  };
}

export function parseProject(files: SourceFile[]): ParsedProject {
  const contracts: ParsedContract[] = [];
  const imports: string[] = [];
  let pragma: string | undefined;
  let totalLines = 0;
  let projectType: ParsedProject["projectType"] = "raw-solidity";

  const paths = files.map((f) => f.path.toLowerCase());
  if (paths.some((p) => p.endsWith("foundry.toml"))) projectType = "foundry";
  else if (paths.some((p) => /hardhat\.config\.(js|ts)$/.test(p))) projectType = "hardhat";
  else if (paths.some((p) => /truffle-config\.(js|ts)$/.test(p))) projectType = "truffle";
  else if (paths.some((p) => p.endsWith("brownie-config.yaml"))) projectType = "brownie";

  for (const file of files) {
    if (!file.path.endsWith(".sol")) continue;
    const original = file.content;
    const clean = stripComments(original);
    totalLines += original.split("\n").length;

    const pragmaMatch = /pragma\s+solidity\s+([^;]+);/.exec(clean);
    if (pragmaMatch && !pragma) pragma = pragmaMatch[1]?.trim();

    for (const m of clean.matchAll(/import\s+(?:[^'"]*?from\s+)?["']([^"']+)["']/g)) {
      if (m[1]) imports.push(m[1]);
    }

    CONTRACT_RE.lastIndex = 0;
    let cm: RegExpExecArray | null;
    while ((cm = CONTRACT_RE.exec(clean))) {
      const kindRaw = cm[1];
      const name = cm[2];
      if (!kindRaw || !name) continue;
      const kind: ContractKind = kindRaw.includes("abstract")
        ? "abstract"
        : (kindRaw as ContractKind);
      const inherits = (cm[3] ?? "")
        .split(",")
        .map((s) => s.trim().replace(/\(.*/, ""))
        .filter(Boolean);
      const openBrace = cm.index + cm[0].length - 1;
      const closeBrace = findMatchingBrace(clean, openBrace);
      const bodyClean = clean.slice(openBrace + 1, closeBrace);
      const bodyOriginal = original.slice(openBrace + 1, closeBrace);

      // state variables: simple heuristic — declarations at depth 0 ending with ';'
      const stateVariables: ParsedContract["stateVariables"] = [];
      const svRe =
        /^\s*((?:mapping\s*\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*(?:\[\])?(?:\.\w+)?)(?:\s+(?:public|private|internal|constant|immutable))*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*)?;/gm;
      let svm: RegExpExecArray | null;
      while ((svm = svRe.exec(bodyClean))) {
        const variableName = svm[2];
        if (!variableName) continue;
        stateVariables.push({
          name: variableName,
          type: (svm[1] ?? "").trim(),
          line: lineOf(original, openBrace + 1 + svm.index),
        });
      }

      const functions: ParsedFunction[] = [];
      FUNCTION_RE.lastIndex = 0;
      let fm: RegExpExecArray | null;
      while ((fm = FUNCTION_RE.exec(bodyClean))) {
        const hasBody = fm[4] === "{";
        const absStart = openBrace + 1 + fm.index;
        const bodyOpen = openBrace + 1 + fm.index + fm[0].length - 1;
        const fn = parseFunction(
          fm[1] ?? "",
          fm[2] ?? "",
          fm[3] ?? "",
          bodyOpen,
          hasBody,
          clean,
          original,
          file.path,
          name,
        );
        if (fn) {
          fn.lineStart = lineOf(original, absStart);
          functions.push(fn);
        }
      }

      // constructor / receive / fallback
      const ctorRe = /\b(constructor|receive|fallback)\s*(\([^)]*\))?[^;{]*\{/g;
      let km: RegExpExecArray | null;
      while ((km = ctorRe.exec(bodyClean))) {
        const bodyOpen = openBrace + 1 + km.index + km[0].length - 1;
        const close = findMatchingBrace(clean, bodyOpen);
        const specialFunctionName = km[1];
        if (!specialFunctionName) continue;
        functions.push({
          name: specialFunctionName,
          contractName: name,
          visibility: "public",
          mutability: /payable/.test(km[0]) ? "payable" : "nonpayable",
          modifiers: [],
          params: km[2] ?? "",
          lineStart: lineOf(original, openBrace + 1 + km.index),
          lineEnd: lineOf(original, close),
          body: original.slice(bodyOpen + 1, close),
          file: file.path,
        });
      }

      contracts.push({
        name,
        kind,
        inherits,
        file: file.path,
        lineStart: lineOf(original, cm.index),
        lineEnd: lineOf(original, closeBrace),
        stateVariables,
        functions,
        usesAssembly: /\bassembly\s*\{/.test(bodyOriginal),
      });
      void bodyOriginal;
    }
  }

  return {
    files,
    ...(pragma === undefined ? {} : { pragma }),
    imports,
    contracts,
    totalLines,
    projectType,
  };
}
