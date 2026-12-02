import { DesktopPush } from "@/hooks/useLiveEvents";
import { useEffect, useState } from "react";

const SEV: Record<string, string> = {
  critical: "border-red-500 bg-red-950/90 text-red-100",
  high:     "border-orange-500 bg-orange-950/90 text-orange-100",
  medium:   "border-yellow-500 bg-yellow-950/90 text-yellow-100",
  low:      "border-green-600 bg-green-950/90 text-green-100",
};
const EMOJI: Record<string, string> = { critical:"🔴", high:"🟠", medium:"🟡", low:"🟢" };

export default function AlertBanner({ push, onDismiss }: { push: DesktopPush; onDismiss: () => void }) {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const t1 = setTimeout(() => setVisible(true), 50);
    let t2: ReturnType<typeof setTimeout> | undefined;
    if (push.severity === "low" || push.severity === "medium") {
      t2 = setTimeout(() => { setVisible(false); setTimeout(onDismiss, 300); }, 8000);
    }
    return () => { clearTimeout(t1); if (t2) clearTimeout(t2); };
  }, [push, onDismiss]);

  return (
    <div className={`fixed top-4 right-4 z-50 max-w-sm w-full border rounded-xl p-4 shadow-2xl transition-all duration-300 ${SEV[push.severity] || SEV.low} ${visible ? "opacity-100 translate-y-0" : "opacity-0 -translate-y-4"}`}>
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <span className="text-lg flex-shrink-0">{EMOJI[push.severity]}</span>
          <div className="min-w-0">
            <p className="text-sm font-semibold truncate">{push.title}</p>
            <p className="text-xs opacity-80 mt-0.5 truncate">{push.body}</p>
            {push.src_ip && <p className="text-xs opacity-60 mt-1 font-mono">src: {push.src_ip}</p>}
          </div>
        </div>
        <button onClick={() => { setVisible(false); setTimeout(onDismiss, 300); }} className="flex-shrink-0 text-xs opacity-60 hover:opacity-100 mt-0.5">✕</button>
      </div>
      {(push.severity === "critical" || push.severity === "high") && (
        <a href="/alerts" className="mt-3 block text-center text-xs font-medium py-1.5 rounded-lg bg-white/10 hover:bg-white/20 transition-colors">View in Alerts →</a>
      )}
    </div>
  );
}
