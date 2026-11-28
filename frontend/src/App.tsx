import { lazy, Suspense } from "react";
import { Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { ErrorBoundary, LoadingRows } from "@/components/common";
import { useAuth } from "@/hooks/auth";
import { AppLayout } from "@/layouts/AppLayout";
import { LoginPage, RegisterPage } from "@/pages/AuthPages";

const DocsPage = lazy(() => import("@/pages/DocsPage").then((m) => ({ default: m.DocsPage })));
const ExplorerPage = lazy(() => import("@/pages/ExplorerPage").then((m) => ({ default: m.ExplorerPage })));
const FindingDetailPage = lazy(() =>
  import("@/pages/FindingDetailPage").then((m) => ({ default: m.FindingDetailPage })),
);
const FindingsPage = lazy(() => import("@/pages/FindingsPage").then((m) => ({ default: m.FindingsPage })));
const IntegrationsPage = lazy(() =>
  import("@/pages/IntegrationsPage").then((m) => ({ default: m.IntegrationsPage })),
);
const OverviewPage = lazy(() => import("@/pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const ReportsPage = lazy(() => import("@/pages/ReportsPage").then((m) => ({ default: m.ReportsPage })));
const ScanDetailPage = lazy(() =>
  import("@/pages/ScanDetailPage").then((m) => ({ default: m.ScanDetailPage })),
);
const SettingsPage = lazy(() => import("@/pages/SettingsPage").then((m) => ({ default: m.SettingsPage })));
const TargetDetailPage = lazy(() =>
  import("@/pages/TargetDetailPage").then((m) => ({ default: m.TargetDetailPage })),
);
const TargetsPage = lazy(() => import("@/pages/TargetsPage").then((m) => ({ default: m.TargetsPage })));
const ScansPage = lazy(() => import("@/pages/ScansPage").then((m) => ({ default: m.ScansPage })));
const HistoryPage = lazy(() => import("@/pages/ScansPage").then((m) => ({ default: m.HistoryPage })));

function RequireAuth() {
  const { user, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return (
      <div className="p-8">
        <LoadingRows rows={4} />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <Outlet />;
}

function GuestOnly() {
  const { user, loading } = useAuth();
  if (loading) return null;
  return user ? <Navigate to="/" replace /> : <Outlet />;
}

function NotFound() {
  return (
    <div className="py-20 text-center">
      <p className="text-4xl font-semibold">404</p>
      <p className="text-muted-foreground mt-2 text-sm">This page does not exist.</p>
    </div>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <Suspense
        fallback={
          <div className="p-8">
            <LoadingRows rows={4} />
          </div>
        }
      >
        <Routes>
          <Route element={<GuestOnly />}>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
          </Route>
          <Route element={<RequireAuth />}>
            <Route element={<AppLayout />}>
              <Route index element={<OverviewPage />} />
              <Route path="targets" element={<TargetsPage />} />
              <Route path="targets/:id" element={<TargetDetailPage />} />
              <Route path="explorer" element={<ExplorerPage />} />
              <Route path="scans" element={<ScansPage />} />
              <Route path="scans/:id" element={<ScanDetailPage />} />
              <Route path="findings" element={<FindingsPage />} />
              <Route path="findings/:id" element={<FindingDetailPage />} />
              <Route path="reports" element={<ReportsPage />} />
              <Route path="history" element={<HistoryPage />} />
              <Route path="integrations" element={<IntegrationsPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="docs" element={<DocsPage />} />
              <Route path="*" element={<NotFound />} />
            </Route>
          </Route>
        </Routes>
      </Suspense>
    </ErrorBoundary>
  );
}
