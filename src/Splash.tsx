import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { loadPref, messages, resolveLocale } from "./i18n";
import { ShieldJ } from "./icons";

const fmt = (tpl: string, vars: Record<string, string | number>) =>
  tpl.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));

export default function Splash() {
  const locale = resolveLocale(loadPref());
  const t = useMemo(() => messages[locale], [locale]);
  const [stage, setStage] = useState("checking");
  const [version, setVersion] = useState("");
  const [percent, setPercent] = useState<number | null>(null);

  useEffect(() => {
    document.documentElement.lang = locale;
    document.title = t.app.title;
  }, [locale, t]);

  useEffect(() => {
    let cancelled = false;
    const unlisten = listen<number | null>("pack-progress", (e) => {
      if (!cancelled) setPercent(e.payload);
    });

    (async () => {
      const started = Date.now();
      try {
        const info = await invoke<{ show_splash: boolean; version: string }>("launch_info");
        if (!cancelled) setVersion(info.version);
        if (info.show_splash) {
          const result = await Promise.race([
            invoke<string>("splash_db_check"),
            new Promise<string>((resolve) => setTimeout(() => resolve("offline"), 20000)),
          ]).catch(() => "offline");
          if (!cancelled) setStage(result);
          const wait = Math.max(450, 1100 - (Date.now() - started));
          await new Promise((resolve) => setTimeout(resolve, wait));
        }
      } catch {
        // The backend watchdog also reveals main if this webview fails.
      } finally {
        if (!cancelled) {
          await invoke("splash_done").catch(() => { /* watchdog fallback */ });
        }
      }
    })();

    return () => {
      cancelled = true;
      void unlisten.then((fn) => fn());
    };
  }, []);

  const stageText = stage === "checking"
    ? (percent !== null && percent > 0
        ? fmt(t.splash.downloading, { percent })
        : t.splash.checking)
    : (t.splash as Record<string, string>)[stage] ?? t.splash.current;

  return (
    <div className="splashpage" role="status" aria-live="polite">
      <div className="splashcard">
        <div className="splashhead">
          <ShieldJ size={38} />
          <div>
            <div className="splashname">{t.app.name}</div>
            <div className="splashtag">{t.splash.tagline}</div>
          </div>
          <div className="splashver">{version ? `v${version}` : ""}</div>
        </div>
        <div className="splashbody">
          <div className="splashtitle">{t.splash.title}</div>
          <div className="splashbar">
            <i style={{ width: `${stage === "checking" ? (percent ?? 18) : 100}%` }} />
          </div>
          <div className="splashstage">{stageText}</div>
        </div>
      </div>
    </div>
  );
}
