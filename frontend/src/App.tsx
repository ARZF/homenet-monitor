import { lazy } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";

import { AppShell } from "./components/AppShell";

const DashboardPage = lazy(() => import("./pages/DashboardPage").then((m) => ({ default: m.DashboardPage })));
const DevicesPage = lazy(() => import("./pages/DevicesPage").then((m) => ({ default: m.DevicesPage })));
const DeviceDetailPage = lazy(() =>
  import("./pages/DeviceDetailPage").then((m) => ({ default: m.DeviceDetailPage })),
);
const InterfacesPage = lazy(() => import("./pages/InterfacesPage").then((m) => ({ default: m.InterfacesPage })));
const TrafficPage = lazy(() => import("./pages/TrafficPage").then((m) => ({ default: m.TrafficPage })));
const AdaptersPage = lazy(() => import("./pages/AdaptersPage").then((m) => ({ default: m.AdaptersPage })));
const NotFoundPage = lazy(() => import("./pages/NotFoundPage").then((m) => ({ default: m.NotFoundPage })));

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/devices" element={<DevicesPage />} />
          <Route path="/devices/:id" element={<DeviceDetailPage />} />
          <Route path="/interfaces" element={<InterfacesPage />} />
          <Route path="/traffic" element={<TrafficPage />} />
          <Route path="/adapters" element={<AdaptersPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
