import { useQuery, useQueryClient } from "@tanstack/react-query";
import * as React from "react";
import { api, setUnauthorizedHandler, tokenStore } from "@/services/api";
import type { Role, User } from "@/types/api";

interface AuthState {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (b: {
    email: string;
    password: string;
    full_name?: string;
    workspace_name?: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  can: (role: Role) => boolean;
}

const AuthContext = React.createContext<AuthState | null>(null);
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const qc = useQueryClient();
  const [hasToken, setHasToken] = React.useState(() => Boolean(tokenStore.get()));
  const me = useQuery({ queryKey: ["me"], queryFn: api.auth.me, enabled: hasToken, retry: false });

  React.useEffect(() => {
    setUnauthorizedHandler(() => {
      setHasToken(false);
      qc.clear();
    });
  }, [qc]);

  const value = React.useMemo<AuthState>(
    () => ({
      user: hasToken ? (me.data ?? null) : null,
      loading: hasToken && me.isLoading,
      login: async (email, password) => {
        const t = await api.auth.login(email, password);
        tokenStore.set(t.access_token);
        setHasToken(true);
        await qc.invalidateQueries({ queryKey: ["me"] });
      },
      register: async (b) => {
        const t = await api.auth.register(b);
        tokenStore.set(t.access_token);
        setHasToken(true);
        await qc.invalidateQueries({ queryKey: ["me"] });
      },
      logout: async () => {
        try {
          await api.auth.logout();
        } finally {
          tokenStore.clear();
          setHasToken(false);
          qc.clear();
        }
      },
      can: (role) => (me.data ? RANK[me.data.role] >= RANK[role] : false),
    }),
    [hasToken, me.data, me.isLoading, qc],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = React.useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
