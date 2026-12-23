import { createFileRoute } from "@tanstack/react-router";
import { AuditWorkspace } from "@/components/audit/AuditWorkspace";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Audit Workspace | Aegis Solidity Security" },
      {
        name: "description",
        content: "Audit verified EVM, proxy, LayerZero OFT, token, bridge, and DEX contracts with cross-chain findings and security scores.",
      },
      { property: "og:title", content: "Audit Workspace | Aegis Solidity Security" },
      {
        property: "og:description",
        content: "Audit verified EVM, proxy, LayerZero OFT, token, bridge, and DEX contracts with cross-chain findings and security scores.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: AuditWorkspace,
});
