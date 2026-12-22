import { MotionConfig } from "motion/react";
import { Layout } from "./components/Layout";
import { ToastProvider } from "./components/ui";
import { useRoute, useTelemetry } from "./lib/hooks";
import { Evaluation } from "./pages/Evaluation";
import { Inspector } from "./pages/Inspector";
import { Logs } from "./pages/Logs";
import { Overview } from "./pages/Overview";
import { Patterns } from "./pages/Patterns";
import { Policy } from "./pages/Policy";
import { Settings } from "./pages/Settings";
import { Signup } from "./pages/Signup";
import { Try } from "./pages/Try";

export default function App() {
  const { route, param } = useRoute();
  // One telemetry socket for the whole console, so the feed survives page changes.
  const telemetry = useTelemetry();
  const logId = param && /^\d+$/.test(param) ? Number(param) : null;

  return (
    <MotionConfig reducedMotion="user">
      <ToastProvider>
        <Layout route={route} socket={telemetry.status} events={telemetry.events} subscribe={telemetry.subscribe}>
          {route === "overview" && <Overview events={telemetry.events} subscribe={telemetry.subscribe} />}
          {route === "inspector" && <Inspector />}
          {route === "logs" && <Logs selectedId={logId} />}
          {route === "patterns" && <Patterns />}
          {route === "policy" && <Policy />}
          {route === "evaluation" && <Evaluation />}
          {route === "settings" && <Settings />}
          {route === "try" && <Try />}
          {route === "signup" && <Signup />}
        </Layout>
      </ToastProvider>
    </MotionConfig>
  );
}
