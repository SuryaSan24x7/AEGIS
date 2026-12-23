import { useMemo, useState, type FormEvent } from "react";
import { useServerFn } from "@tanstack/react-start";
import { BookOpenText, LoaderCircle, RotateCcw, Send, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { askAuditQuestion } from "@/lib/audit/qa.functions";
import {
  AUDIT_QA_MAX_HISTORY_MESSAGES,
  AUDIT_QA_MAX_QUESTION_LENGTH,
  buildAuditQaContext,
  type AuditQaCitation,
  type AuditQaMessage,
} from "@/lib/audit/qa";
import type { Audit } from "@/lib/audit/types";

export function AuditQaPanel({
  audit,
  onOpenCitation,
}: {
  audit: Audit;
  onOpenCitation: (citation: AuditQaCitation) => void;
}) {
  const askQuestion = useServerFn(askAuditQuestion);
  const context = useMemo(() => buildAuditQaContext(audit), [audit]);
  const [messages, setMessages] = useState<AuditQaMessage[]>([]);
  const [question, setQuestion] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pendingQuestion, setPendingQuestion] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);

  async function submitQuestion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedQuestion = question.trim();
    if (!trimmedQuestion || isLoading || audit.status !== "done") return;

    setIsLoading(true);
    setError(null);
    setPendingQuestion(trimmedQuestion);
    try {
      const history = messages
        .slice(-AUDIT_QA_MAX_HISTORY_MESSAGES)
        .map(({ role, content }) => ({ role, content }));
      const result = await askQuestion({
        data: { question: trimmedQuestion, context, history },
      });
      if (!result.ok) {
        setError(result.error);
        return;
      }
      setMessages((previous) => [
        ...previous,
        { role: "user", content: trimmedQuestion, citations: [] },
        {
          role: "assistant",
          content: result.answer.answer,
          citations: result.answer.citations,
        },
      ]);
      setQuestion("");
    } catch {
      setError("The answer could not be completed. Your question is still here so you can try again.");
    } finally {
      setIsLoading(false);
      setPendingQuestion(null);
    }
  }

  return (
    <section className="border-y border-border" aria-labelledby="audit-qa-title">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-4 py-4 sm:px-5">
        <div>
          <h3 id="audit-qa-title" className="flex items-center gap-2 text-sm font-semibold">
            <BookOpenText className="size-4 text-primary" /> Ask about this audit
          </h3>
          <p className="mt-1 text-xs text-muted-foreground">
            {context.findings.length} findings · {context.sources.length} source excerpts
          </p>
        </div>
        {messages.length > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            title="Clear conversation"
            aria-label="Clear conversation"
            disabled={isLoading}
            onClick={() => {
              setMessages([]);
              setError(null);
              setQuestion("");
            }}
          >
            <RotateCcw />
          </Button>
        )}
      </div>

      <div className="max-h-[560px] min-h-48 space-y-4 overflow-y-auto px-4 py-4 sm:px-5" aria-live="polite">
        {messages.length === 0 && !pendingQuestion && (
          <div className="flex min-h-40 flex-col items-center justify-center px-4 text-center">
            <BookOpenText className="size-6 text-muted-foreground" aria-hidden="true" />
            <p className="mt-3 text-sm font-medium">Review findings and source evidence</p>
            <p className="mt-1 max-w-md text-xs leading-5 text-muted-foreground">
              Ask about a finding, an affected function, or how the cited code supports a scanner signal.
            </p>
          </div>
        )}
        {messages.map((message, index) => (
          <article
            key={`${message.role}-${index}`}
            className={message.role === "assistant" ? "border-l-2 border-primary/60 pl-3" : "ml-auto max-w-[92%] border-r-2 border-border pr-3 text-right"}
          >
            <p className="mb-1 font-mono text-[9px] uppercase tracking-wider text-muted-foreground">
              {message.role === "assistant" ? "Aegis · evidence review" : "Auditor"}
            </p>
            <p className="whitespace-pre-wrap break-words text-sm leading-6">{message.content}</p>
            {message.role === "assistant" && message.citations.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {message.citations.map((citation, citationIndex) => (
                  <Button
                    key={`${citation.findingId ?? ""}-${citation.sourceId ?? ""}-${citationIndex}`}
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-auto max-w-full items-start whitespace-normal px-2 py-1.5 text-left text-[10px]"
                    aria-label={`Open reference ${citation.findingTitle ?? citation.path ?? "audit evidence"}`}
                    onClick={() => onOpenCitation(citation)}
                  >
                    <span className="min-w-0 break-all font-mono">
                      {citation.findingTitle ?? citation.path ?? "Audit finding"}
                      {citation.lineStart !== null && citation.lineEnd !== null
                        ? ` · lines ${citation.lineStart}–${citation.lineEnd}`
                        : ""}
                    </span>
                  </Button>
                ))}
              </div>
            )}
            {message.role === "assistant" && message.citations.length === 0 && (
              <p className="mt-2 text-[10px] text-muted-foreground">No finding or source reference was verified for this answer.</p>
            )}
          </article>
        ))}
        {pendingQuestion && (
          <div className="ml-auto max-w-[92%] border-r-2 border-border pr-3 text-right">
            <p className="mb-1 font-mono text-[9px] uppercase text-muted-foreground">Auditor</p>
            <p className="whitespace-pre-wrap break-words text-sm leading-6">{pendingQuestion}</p>
          </div>
        )}
        {isLoading && (
          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <LoaderCircle className="size-3.5 animate-spin text-primary" /> Reviewing report evidence…
          </p>
        )}
      </div>

      {error && (
        <p role="alert" className="mx-4 mb-3 border-l-2 border-destructive px-3 py-2 text-xs text-destructive sm:mx-5">
          {error}
        </p>
      )}

      <form onSubmit={(event) => void submitQuestion(event)} className="border-t border-border px-4 py-4 sm:px-5">
        <label htmlFor="audit-question" className="mb-2 block text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          Your question
        </label>
        <Textarea
          id="audit-question"
          value={question}
          maxLength={AUDIT_QA_MAX_QUESTION_LENGTH}
          rows={3}
          placeholder="Ask about a finding or code path…"
          disabled={audit.status !== "done" || isLoading}
          onChange={(event) => setQuestion(event.target.value)}
          className="resize-y text-sm"
        />
        <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
          <p className="flex min-w-0 items-center gap-1.5 text-[10px] leading-4 text-muted-foreground">
            <ShieldAlert className="size-3.5 shrink-0" /> AI explanations are not a substitute for manual review.
          </p>
          <div className="flex items-center gap-3">
            <span className="font-mono text-[10px] text-muted-foreground">
              {question.length}/{AUDIT_QA_MAX_QUESTION_LENGTH}
            </span>
            <Button type="submit" size="sm" disabled={audit.status !== "done" || isLoading || !question.trim()}>
              {isLoading ? <LoaderCircle className="animate-spin" /> : <Send />}
              Ask
            </Button>
          </div>
        </div>
      </form>
    </section>
  );
}