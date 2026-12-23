import { useRef, useState } from "react";
import { unzipSync, strFromU8 } from "fflate";
import { Loader2, Play, Upload, Link2, FileCode2, FlaskConical } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";
import { ReferenceContractPicker } from "@/components/audit/ReferenceContractPicker";
import { toast } from "sonner";
import { NETWORKS, isValidEvmAddress } from "@/lib/audit/networks";
import { DEMO_FILES, DEMO_LABEL } from "@/lib/audit/demo";
import { SCANNERS } from "@/lib/audit/scanners";
import type { SourceFile } from "@/lib/audit/types";

export interface ScanSubmit {
  inputKind: "address" | "source" | "upload" | "demo";
  label: string;
  files: SourceFile[];
  chainId?: number;
  address?: string;
  enabledScanners: string[];
}

const SAMPLE_HINT = `// Paste one or more Solidity files
pragma solidity ^0.8.20;

contract MyToken { }`;

export function ScanForm({
  onSubmit,
  running,
}: {
  onSubmit: (req: ScanSubmit) => void;
  running: boolean;
}) {
  const [chainId, setChainId] = useState("1");
  const [address, setAddress] = useState("");
  const [source, setSource] = useState("");
  const [uploaded, setUploaded] = useState<SourceFile[]>([]);
  const [enabled, setEnabled] = useState<string[]>(SCANNERS.map((s) => s.name));
  const fileRef = useRef<HTMLInputElement>(null);

  const toggle = (name: string) =>
    setEnabled((e) => (e.includes(name) ? e.filter((n) => n !== name) : [...e, name]));

  async function handleFiles(list: FileList | null) {
    if (!list?.length) return;
    const out: SourceFile[] = [];
    for (const f of Array.from(list)) {
      if (f.name.endsWith(".zip")) {
        const buf = new Uint8Array(await f.arrayBuffer());
        const entries = unzipSync(buf, {
          filter: (e) => e.name.endsWith(".sol") || /foundry\.toml|hardhat\.config/.test(e.name),
        });
        for (const [path, data] of Object.entries(entries)) {
          if (!data.length) continue;
          out.push({ path, content: strFromU8(data) });
        }
      } else if (f.name.endsWith(".sol") || /\.(toml|json|js|ts)$/.test(f.name)) {
        out.push({ path: f.name, content: await f.text() });
      }
    }
    if (!out.length) {
      toast.error("No Solidity files found in the selection");
      return;
    }
    setUploaded(out);
    toast.success(`${out.length} file(s) staged for analysis`);
  }

  return (
    <div className="rounded-md border border-border bg-card p-4 sm:p-5 card-ring">
      <Tabs defaultValue="address">
        <TabsList className="grid w-full grid-cols-4">
          <TabsTrigger value="address" className="gap-1.5">
            <Link2 className="size-3.5" /> On-chain
          </TabsTrigger>
          <TabsTrigger value="source" className="gap-1.5">
            <FileCode2 className="size-3.5" /> Source
          </TabsTrigger>
          <TabsTrigger value="upload" className="gap-1.5">
            <Upload className="size-3.5" /> Upload
          </TabsTrigger>
          <TabsTrigger value="demo" className="gap-1.5">
            <FlaskConical className="size-3.5" /> Demo
          </TabsTrigger>
        </TabsList>

        <TabsContent value="address" className="mt-4 space-y-3">
          <div className="flex flex-col gap-3 sm:flex-row">
            <Select value={chainId} onValueChange={setChainId}>
              <SelectTrigger className="sm:w-56">
                <SelectValue placeholder="Network" />
              </SelectTrigger>
              <SelectContent>
                {NETWORKS.map((n) => (
                  <SelectItem key={n.chainId} value={String(n.chainId)}>
                    {n.name}
                    {n.testnet ? " (testnet)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              placeholder="0x… contract address"
              value={address}
              onChange={(e) => setAddress(e.target.value.trim())}
              className="font-mono"
            />
          </div>
          <p className="text-xs text-muted-foreground">
            Fetches deployed bytecode over JSON-RPC, resolves EIP-1967 / EIP-1167 proxies, and reviews
            verified proxy and implementation sources from Sourcify when available.
          </p>
          <ReferenceContractPicker
            chainId={Number(chainId)}
            address={address}
            onSelect={(nextChainId, nextAddress) => {
              setChainId(String(nextChainId));
              setAddress(nextAddress);
            }}
          />
          <RunButton
            running={running}
            disabled={!isValidEvmAddress(address)}
            onClick={() =>
              onSubmit({
                inputKind: "address",
                label: `${address.slice(0, 10)}…${address.slice(-6)}`,
                files: [],
                chainId: Number(chainId),
                address,
                enabledScanners: enabled,
              })
            }
          />
        </TabsContent>

        <TabsContent value="source" className="mt-4 space-y-3">
          <Textarea
            value={source}
            onChange={(e) => setSource(e.target.value)}
            placeholder={SAMPLE_HINT}
            className="min-h-52 font-mono text-xs"
          />
          <RunButton
            running={running}
            disabled={source.trim().length < 20}
            onClick={() =>
              onSubmit({
                inputKind: "source",
                label: "Pasted Solidity source",
                files: [{ path: "Contract.sol", content: source }],
                enabledScanners: enabled,
              })
            }
          />
        </TabsContent>

        <TabsContent value="upload" className="mt-4 space-y-3">
          <div
            onClick={() => fileRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              void handleFiles(e.dataTransfer.files);
            }}
            className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-md border border-dashed border-border bg-background/40 py-10 text-center transition-colors hover:border-primary/50"
          >
            <Upload className="size-5 text-muted-foreground" />
            <p className="text-sm text-foreground">Drop a .zip repo or .sol files</p>
            <p className="text-xs text-muted-foreground">
              Foundry / Hardhat / Truffle layouts are detected automatically
            </p>
            <input
              ref={fileRef}
              type="file"
              multiple
              accept=".sol,.zip,.toml,.json"
              className="hidden"
              onChange={(e) => void handleFiles(e.target.files)}
            />
          </div>
          {uploaded.length > 0 && (
            <p className="font-mono text-xs text-primary">{uploaded.length} file(s) staged</p>
          )}
          <RunButton
            running={running}
            disabled={uploaded.length === 0}
            onClick={() =>
              onSubmit({
                inputKind: "upload",
                label: `Uploaded project (${uploaded.length} files)`,
                files: uploaded,
                enabledScanners: enabled,
              })
            }
          />
        </TabsContent>

        <TabsContent value="demo" className="mt-4 space-y-3">
          <p className="text-sm text-muted-foreground">
            Run the full pipeline against <span className="font-mono text-foreground">AegisVault.sol</span>{" "}
            — an intentionally vulnerable vault that triggers reentrancy, tx.origin auth, weak
            randomness, unchecked sends, DoS loops and more.
          </p>
          <RunButton
            running={running}
            onClick={() =>
              onSubmit({
                inputKind: "demo",
                label: DEMO_LABEL,
                files: DEMO_FILES,
                enabledScanners: enabled,
              })
            }
          />
        </TabsContent>
      </Tabs>

      <div className="mt-5 border-t border-border pt-4">
        <p className="mb-2 text-xs font-medium uppercase tracking-wider text-muted-foreground">
          Analysis engines
        </p>
        <div className="flex flex-wrap gap-x-5 gap-y-2">
          {SCANNERS.map((s) => (
            <label key={s.name} className="flex cursor-pointer items-center gap-2 text-xs">
              <Checkbox
                checked={enabled.includes(s.name)}
                onCheckedChange={() => toggle(s.name)}
              />
              <span className="text-foreground">{s.name}</span>
              <span className="font-mono text-[10px] text-muted-foreground">{s.kind}</span>
            </label>
          ))}
        </div>
      </div>
    </div>
  );
}

function RunButton({
  onClick,
  disabled,
  running,
}: {
  onClick: () => void;
  disabled?: boolean;
  running: boolean;
}) {
  return (
    <Button onClick={onClick} disabled={disabled || running} className="w-full sm:w-auto">
      {running ? (
        <>
          <Loader2 className="size-4 animate-spin" /> Analyzing…
        </>
      ) : (
        <>
          <Play className="size-4" /> Run security audit
        </>
      )}
    </Button>
  );
}
