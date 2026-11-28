import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type * as React from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { vi } from "vitest";
import { AuthProvider } from "@/hooks/auth";
import { ThemeProvider } from "@/hooks/theme";
import type { User } from "@/types/api";

export const USER: User = {
  id: "u1",
  email: "owner@example.com",
  full_name: "Owner",
  role: "admin",
  is_active: true,
  workspace_id: "w1",
  created_at: "2026-01-01T00:00:00Z",
  last_login_at: null,
};

type Handler = (url: URL, init: RequestInit) => unknown | Promise<unknown>;
export type Routes_ = Record<string, Handler | unknown>;

export function mockApi(routes: Routes_) {
  const calls: { method: string; path: string; body: unknown }[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init.method ?? "GET").toUpperCase();
    const key = `${method} ${url.pathname.replace("/api/v1", "")}`;
    const body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ method, path: url.pathname + url.search, body });
    const match = Object.keys(routes).find(
      (k) => k === key || (k.endsWith("*") && key.startsWith(k.slice(0, -1))),
    );
    if (!match) return new Response(JSON.stringify({ detail: `unmocked ${key}` }), { status: 404 });
    const h = routes[match];
    const value = typeof h === "function" ? await (h as Handler)(url, init) : h;
    if (value instanceof Response) return value;
    return new Response(JSON.stringify(value), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}

export function renderApp(ui: React.ReactElement, { path = "/", route = "/" } = {}) {
  sessionStorage.setItem("apishield.token", "test-token");
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={[route]}>
          <AuthProvider>
            <Routes>
              <Route path={path} element={ui} />
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

export const page = <T,>(items: T[]) => ({ items, total: items.length, page: 1, page_size: 25 });
