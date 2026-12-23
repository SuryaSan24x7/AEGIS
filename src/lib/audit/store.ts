import { create } from "zustand";
import type { Audit, Severity } from "./types";

interface AuditState {
  audits: Audit[];
  currentId: string | null;
  running: boolean;
  severityFilter: Set<Severity>;
  scannerFilter: string | null;
  query: string;
  selectedFindingId: string | null;
  upsert: (audit: Audit) => void;
  setRunning: (v: boolean) => void;
  select: (id: string | null) => void;
  toggleSeverity: (s: Severity) => void;
  resetFilters: () => void;
  setScannerFilter: (s: string | null) => void;
  setQuery: (q: string) => void;
  setSelectedFinding: (id: string | null) => void;
  current: () => Audit | undefined;
}

export const useAuditStore = create<AuditState>((set, get) => ({
  audits: [],
  currentId: null,
  running: false,
  severityFilter: new Set<Severity>(),
  scannerFilter: null,
  query: "",
  selectedFindingId: null,
  upsert: (audit) =>
    set((s) => {
      const idx = s.audits.findIndex((a) => a.id === audit.id);
      const audits = idx >= 0 ? s.audits.map((a, i) => (i === idx ? audit : a)) : [audit, ...s.audits];
      return { audits, currentId: audit.id };
    }),
  setRunning: (v) => set({ running: v }),
  select: (id) => set({ currentId: id, selectedFindingId: null }),
  toggleSeverity: (sev) =>
    set((s) => {
      const next = new Set(s.severityFilter);
      if (next.has(sev)) next.delete(sev);
      else next.add(sev);
      return { severityFilter: next };
    }),
  resetFilters: () => set({ severityFilter: new Set<Severity>(), scannerFilter: null, query: "" }),
  setScannerFilter: (s) => set({ scannerFilter: s }),
  setQuery: (q) => set({ query: q }),
  setSelectedFinding: (id) => set({ selectedFindingId: id }),
  current: () => get().audits.find((a) => a.id === get().currentId),
}));
