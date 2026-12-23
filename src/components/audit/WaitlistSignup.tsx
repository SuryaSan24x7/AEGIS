import { useState, type FormEvent } from "react";
import { ArrowRight, Check, LoaderCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { supabase } from "@/integrations/supabase/client";

type SignupState = "idle" | "submitting" | "success" | "error";

export function WaitlistSignup() {
  const [email, setEmail] = useState("");
  const [state, setState] = useState<SignupState>("idle");

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail) return;

    setState("submitting");
    try {
      const { error } = await supabase
        .from("waitlist_signups")
        .insert({ email: normalizedEmail });

      if (error && error.code !== "23505") {
        setState("error");
        return;
      }

      setEmail("");
      setState("success");
    } catch {
      setState("error");
    }
  }

  return (
    <div className="min-w-0">
      {state === "success" ? (
        <div className="flex min-h-10 items-center gap-2 text-sm font-medium text-primary" role="status">
          <Check className="size-4 shrink-0" aria-hidden="true" />
          <span>You’re on the list. Thanks for your interest in Aegis.</span>
        </div>
      ) : (
        <form className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto]" onSubmit={handleSubmit}>
          <label className="sr-only" htmlFor="aegis-waitlist-email">
            Email address
          </label>
          <Input
            id="aegis-waitlist-email"
            type="email"
            autoComplete="email"
            required
            maxLength={254}
            placeholder="you@company.com"
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
              if (state === "error") setState("idle");
            }}
            disabled={state === "submitting"}
            className="h-10 min-w-0 bg-background text-sm"
          />
          <Button type="submit" disabled={state === "submitting"} className="h-10 w-full sm:w-auto">
            {state === "submitting" ? (
              <LoaderCircle className="animate-spin" aria-hidden="true" />
            ) : (
              <ArrowRight aria-hidden="true" />
            )}
            Join waitlist
          </Button>
          <p
            className="text-xs text-destructive sm:col-span-2"
            role="alert"
            hidden={state !== "error"}
          >
            We couldn’t save that address. Please try again.
          </p>
        </form>
      )}
      <p className="mt-2 text-xs text-muted-foreground">
        Your email is stored for Aegis early-access requests. No account needed.
      </p>
    </div>
  );
}