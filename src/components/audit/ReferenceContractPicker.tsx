import { useEffect, useMemo, useState } from "react";
import { Check, ExternalLink, Search, Star } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { getNetwork } from "@/lib/audit/networks";
import {
  NON_EVM_REFERENCES,
  REFERENCE_DEPLOYMENTS,
  type ReferenceCategory,
} from "@/lib/audit/references";
import { cn } from "@/lib/utils";

const STORAGE_KEY = "aegis.tracked-contracts.v1";
const CATEGORIES: { id: "all" | ReferenceCategory; label: string }[] = [
  { id: "all", label: "All" },
  { id: "layerzero", label: "LayerZero" },
  { id: "stablecoin", label: "Stablecoins" },
  { id: "wormhole", label: "Wormhole" },
  { id: "defi", label: "DeFi" },
];

export function ReferenceContractPicker({
  chainId,
  address,
  onSelect,
}: {
  chainId: number;
  address: string;
  onSelect: (chainId: number, address: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<"all" | ReferenceCategory>("all");
  const [trackedOnly, setTrackedOnly] = useState(false);
  const [tracked, setTracked] = useState<Set<string>>(new Set());

  useEffect(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "[]") as unknown;
      if (Array.isArray(saved)) {
        setTracked(new Set(saved.filter((item): item is string => typeof item === "string")));
      }
    } catch {
      // A malformed or unavailable local store should not block auditing.
    }
  }, []);

  const filtered = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return REFERENCE_DEPLOYMENTS.filter((deployment) => {
      if (category !== "all" && deployment.category !== category) return false;
      if (trackedOnly && !tracked.has(deployment.key)) return false;
      if (!normalized) return true;
      const network = getNetwork(deployment.chainId);
      return [
        deployment.name,
        deployment.protocol,
        deployment.address,
        deployment.description,
        network?.name ?? "",
        network?.shortName ?? "",
        deployment.eid === undefined ? "" : `eid ${deployment.eid}`,
        ...deployment.tags,
      ]
        .join(" ")
        .toLowerCase()
        .includes(normalized);
    });
  }, [category, query, tracked, trackedOnly]);

  function toggleTracked(key: string) {
    setTracked((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify([...next]));
      } catch {
        // Tracking remains available for this session when storage is unavailable.
      }
      return next;
    });
  }

  const normalizedAddress = address.toLowerCase();

  return (
    <section aria-labelledby="verified-registry-heading" className="border-t border-border pt-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <div>
          <h3 id="verified-registry-heading" className="text-xs font-medium">
            Verified contract registry
          </h3>
          <p className="mt-0.5 text-[10px] text-muted-foreground">
            Select a deployment to switch chain and fill its address.
          </p>
        </div>
        <Button
          type="button"
          variant={trackedOnly ? "secondary" : "ghost"}
          size="sm"
          className="h-7 shrink-0 gap-1 px-2 text-[10px]"
          aria-pressed={trackedOnly}
          onClick={() => setTrackedOnly((value) => !value)}
        >
          <Star className={cn("size-3", trackedOnly && "fill-current")} /> Tracked ({tracked.size})
        </Button>
      </div>

      <div className="relative mb-2">
        <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="USDC, OFT, Wormhole, EID…"
          aria-label="Search verified contracts"
          className="h-8 pl-8 text-xs"
        />
      </div>

      <div className="mb-2 flex flex-wrap gap-1">
        {CATEGORIES.map((item) => (
          <Button
            key={item.id}
            type="button"
            variant={category === item.id ? "secondary" : "ghost"}
            size="sm"
            className="h-6 px-2 text-[9px]"
            onClick={() => setCategory(item.id)}
          >
            {item.label}
          </Button>
        ))}
      </div>

      <div className="max-h-60 divide-y divide-border overflow-y-auto border-y border-border">
        {filtered.length ? (
          filtered.map((deployment) => {
            const network = getNetwork(deployment.chainId);
            const selected =
              chainId === deployment.chainId && normalizedAddress === deployment.address.toLowerCase();
            const isTracked = tracked.has(deployment.key);
            return (
              <div key={deployment.key} className={cn("flex items-stretch", selected && "bg-accent/70")}>
                <button
                  type="button"
                  className="min-w-0 flex-1 px-2 py-2 text-left hover:bg-accent/50"
                  onClick={() => onSelect(deployment.chainId, deployment.address)}
                  title={deployment.description}
                >
                  <span className="flex items-center gap-1.5">
                    {selected && <Check className="size-3 shrink-0 text-primary" />}
                    <span className="truncate text-[11px] font-medium">{deployment.name}</span>
                  </span>
                  <span className="mt-0.5 flex flex-wrap items-center gap-x-1.5 font-mono text-[9px] text-muted-foreground">
                    <span>{network?.shortName ?? `Chain ${deployment.chainId}`}</span>
                    <span>· {deployment.chainId}</span>
                    {deployment.eid !== undefined && <span className="text-primary">· EID {deployment.eid}</span>}
                  </span>
                  <span className="mt-0.5 block truncate font-mono text-[9px] text-muted-foreground">
                    {deployment.address}
                  </span>
                </button>
                <button
                  type="button"
                  className={cn(
                    "flex w-8 shrink-0 items-center justify-center text-muted-foreground hover:bg-accent/50 hover:text-primary",
                    isTracked && "text-primary",
                  )}
                  aria-label={`${isTracked ? "Stop tracking" : "Track"} ${deployment.name} on ${network?.shortName ?? deployment.chainId}`}
                  aria-pressed={isTracked}
                  onClick={() => toggleTracked(deployment.key)}
                >
                  <Star className={cn("size-3.5", isTracked && "fill-current")} />
                </button>
              </div>
            );
          })
        ) : (
          <p className="px-3 py-6 text-center text-[11px] text-muted-foreground">
            {trackedOnly && tracked.size === 0
              ? "Star a contract to keep it in your tracked list."
              : "No deployments match these filters."}
          </p>
        )}
      </div>

      {(category === "all" || category === "wormhole") &&
        (!query || "solana wormhole".includes(query.toLowerCase())) && (
          <details className="mt-2 text-[10px] text-muted-foreground">
            <summary className="cursor-pointer">Solana Wormhole programs (reference only)</summary>
            <div className="mt-1 space-y-1 border-l border-border pl-2">
              {NON_EVM_REFERENCES.map((reference) => (
                <a
                  key={reference.address}
                  href={`https://explorer.solana.com/address/${reference.address}`}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1 hover:text-primary"
                >
                  {reference.name} <ExternalLink className="size-2.5" />
                </a>
              ))}
              <p>Solidity analysis is EVM-only; these links open the Solana explorer.</p>
            </div>
          </details>
        )}

      <p className="mt-2 text-[9px] leading-4 text-muted-foreground">
        {REFERENCE_DEPLOYMENTS.length} EVM deployments from the supplied registry. Known status helps identification, not security endorsement.
      </p>
    </section>
  );
}
