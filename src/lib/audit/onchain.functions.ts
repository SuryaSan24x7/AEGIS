import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { fetchOnchainInfo } from "./onchain";

export const getOnchainInfo = createServerFn({ method: "POST" })
  .inputValidator((data: unknown) =>
    z
      .object({
        chainId: z.number().int().positive(),
        address: z.string().regex(/^0x[a-fA-F0-9]{40}$/, "Invalid EVM address"),
      })
      .parse(data),
  )
  .handler(async ({ data }) => {
    return await fetchOnchainInfo(data.chainId, data.address);
  });
