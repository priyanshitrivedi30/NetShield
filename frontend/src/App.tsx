import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import Layout from "@/components/Layout";
import Login from "@/pages/Login";
import Dashboard from "@/pages/Dashboard";
import Alerts from "@/pages/Alerts";
import Forensics from "@/pages/Forensics";
import Scan from "@/pages/Scan";
import Settings from "@/pages/Settings";

function RequireAuth({ children }: { children: React.ReactNode }) {
  const token = localStorage.getItem("nids_token");
  return token ? <>{children}</> : <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/" element={<RequireAuth><Layout /></RequireAuth>}>
          <Route index element={<Dashboard />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="forensics" element={<Forensics />} />
          <Route path="scan" element={<Scan />} />
          <Route path="settings" element={<Settings />} />
          <Route path="firewall" element={<Navigate to="/" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
