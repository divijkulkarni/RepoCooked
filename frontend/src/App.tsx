import React from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { AppShell } from "./components/AppShell";
const QuantumPage = React.lazy(() => import("./quantum/Workspace"));
const LandingPage = React.lazy(() => import("./pages/LandingPage").then(m => ({default: m.LandingPage})));
const DashboardPage = React.lazy(() => import("./pages/DashboardPage").then(m => ({default: m.DashboardPage})));
const ScannerPage = React.lazy(() => import("./pages/ScannerPage").then(m => ({default: m.ScannerPage})));
const ScanResultsPage = React.lazy(() => import("./pages/ScanResultsPage").then(m => ({default: m.ScanResultsPage})));
const FindingDetailPage = React.lazy(() => import("./pages/FindingDetailPage").then(m => ({default: m.FindingDetailPage})));
const IntelligencePage = React.lazy(() => import("./pages/IntelligencePage").then(m => ({default: m.IntelligencePage})));
const ReportsPage = React.lazy(() => import("./pages/ReportsPage").then(m => ({default: m.ReportsPage})));
const SettingsPage = React.lazy(() => import("./pages/SettingsPage").then(m => ({default: m.SettingsPage})));

export default function App() {
  return (
    <BrowserRouter>
      <React.Suspense fallback={<div role="status" className="p-8 text-slate-300">Loading workspace…</div>}>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/home" element={<LandingPage />} />
        <Route
          path="/dashboard"
          element={
            <AppShell>
              <DashboardPage />
            </AppShell>
          }
        />
        <Route
          path="/scanner"
          element={
            <AppShell>
              <ScannerPage />
            </AppShell>
          }
        />
        <Route
          path="/scans/:scanId"
          element={
            <AppShell>
              <ScanResultsPage />
            </AppShell>
          }
        />
        <Route
          path="/scans/:scanId/findings/:findingId"
          element={
            <AppShell>
              <FindingDetailPage />
            </AppShell>
          }
        />
        <Route
          path="/intelligence"
          element={
            <AppShell>
              <IntelligencePage />
            </AppShell>
          }
        />
        <Route
          path="/scans/:scanId/intelligence"
          element={
            <AppShell>
              <IntelligencePage />
            </AppShell>
          }
        />
        <Route
          path="/reports"
          element={
            <AppShell>
              <ReportsPage />
            </AppShell>
          }
        />
        <Route
          path="/settings"
          element={
            <AppShell>
              <SettingsPage />
            </AppShell>
          }
        />
        <Route path="/quantum/:section?" element={<AppShell><QuantumPage /></AppShell>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      </React.Suspense>
    </BrowserRouter>
  );
}
