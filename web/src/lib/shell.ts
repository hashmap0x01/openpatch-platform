import { createContext, useContext } from "react";
import type { ViewId } from "@/lib/types";

export interface ShellApi {
  view: ViewId;
  navigate: (view: ViewId) => void;
  openNode: (id: string) => void;
  pendingNode: string | null;
  consumePendingNode: () => void;
  connectOpen: boolean;
  openConnect: () => void;
  closeConnect: () => void;
  theme: "dark" | "light";
  toggleTheme: () => void;
}

export const ShellContext = createContext<ShellApi | null>(null);

export function useShell(): ShellApi {
  const ctx = useContext(ShellContext);
  if (!ctx) throw new Error("useShell must be used inside the app shell");
  return ctx;
}
