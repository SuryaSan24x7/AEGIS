import { useMemo, type ReactNode } from "react";
import { cn } from "@/lib/utils";

const TOKEN_RE =
  /(\/\/.*$)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\b(0x[0-9a-fA-F]+|\d+)\b|\b(pragma|solidity|contract|interface|library|abstract|function|modifier|constructor|event|emit|struct|enum|mapping|returns|return|memory|storage|calldata|public|private|internal|external|view|pure|payable|require|revert|assert|if|else|for|while|do|break|continue|new|delete|using|is|import|address|uint256|uint|int|bool|bytes32|bytes|string|indexed|immutable|constant|override|virtual|unchecked|assembly|try|catch|type|this|super)\b/g;

function highlight(line: string): ReactNode[] {
  const tokens: ReactNode[] = [];
  let lastIndex = 0;
  let key = 0;

  for (const match of line.matchAll(TOKEN_RE)) {
    const index = match.index;
    if (index > lastIndex) tokens.push(line.slice(lastIndex, index));
    const className = match[1]
      ? "tok-comment"
      : match[2]
        ? "tok-string"
        : match[3]
          ? "tok-number"
          : "tok-keyword";
    tokens.push(
      <span key={`token-${key}`} className={className}>
        {match[0]}
      </span>,
    );
    key += 1;
    lastIndex = index + match[0].length;
  }

  if (lastIndex < line.length) tokens.push(line.slice(lastIndex));
  return tokens;
}

export function CodeViewer({
  code,
  highlightLines = [],
  focusLine,
  className,
  maxHeight = "60vh",
}: {
  code: string;
  highlightLines?: number[];
  focusLine?: number;
  className?: string;
  maxHeight?: string;
}) {
  const lines = useMemo(() => code.split("\n"), [code]);
  const hl = useMemo(() => new Set(highlightLines), [highlightLines]);

  return (
    <div
      className={cn(
        "code-viewer overflow-auto rounded-md border border-border bg-background font-mono text-[12.5px] leading-[1.65]",
        className,
      )}
      style={{ maxHeight }}
    >
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, index) => {
            const lineNumber = index + 1;
            const isHighlighted = hl.has(lineNumber);
            return (
              <tr
                key={lineNumber}
                id={focusLine === lineNumber ? "code-focus" : undefined}
                className={cn(isHighlighted && "bg-critical/10")}
              >
                <td
                  className={cn(
                    "w-12 select-none border-r border-border/60 px-2 text-right align-top text-muted-foreground/60",
                    isHighlighted && "border-critical/50 text-critical",
                  )}
                >
                  {lineNumber}
                </td>
                <td className="whitespace-pre px-3 align-top text-foreground/90">
                  <span>{line ? highlight(line) : "\u00a0"}</span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
