import { Fragment, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { exit } from "@tauri-apps/plugin-process";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { LanguagePref, loadPref, messages, resolveLocale, savePref } from "./i18n";
import { BtnIcon, LampIcon, ShieldJ } from "./icons";
import changelogMd from "./changelog.generated.md?raw";

type Tab = "home" | "scan" | "quarantine" | "settings";
type StateKey = "ok" | "bad" | "warn" | "scan";
type UsbMode = "ask" | "auto" | "off";
type DownloadMode = "ask" | "auto_quarantine" | "off";
type MlMode = "off" | "shadow";
const TABS: Tab[] = ["home", "scan", "quarantine", "settings"];
const DOT: Record<StateKey, string> = { ok: "#16A34A", bad: "#DC2626", warn: "#F59E0B", scan: "#0284C7" };

type Verdict = "aman" | "hati_hati" | "berbahaya";
interface Finding {
  id: string; path: string; name: string; is_dir: boolean; size: number;
  verdict: Verdict; rule_id: string; reason_code: string; action: string;
  hidden: boolean; system: boolean; sha256: string | null;
  detector: string; detail: string | null; modified_unix: number | null;
}
interface PackInfo {
  installed: boolean; version: string | null; created_at_unix: number | null;
  total: number; signed: boolean; stale: boolean; ml_models?: string[];
}
interface EngineStatus {
  state: string; version: string | null; source: string | null;
  db_updated_unix: number | null; downloading_percent: number | null;
  downloading_speed_kbps: number | null; downloading_eta_secs: number | null; downloading_connections: number | null;
  message: string | null; latest_version: string; update_available: boolean;
}
interface ScanReport {
  root: string; cancelled: boolean; scanned_files: number; scanned_dirs: number;
  skipped: number; findings: Finding[]; danger_count: number; caution_count: number;
  known_publisher_count: number; vanished?: number; cached_files?: number;
}
interface CleanReport { dry_run: boolean; unhidden: number; quarantined: number; skipped: number; changes: unknown[] }
interface QuarantineItem { id: string; original_path: string; name: string; size: number; sha256: string; verdict: string; rule_id: string; reason_code: string; quarantined_at_unix: number; source_scan: string; vault_file: string }
interface AuditEntry { ts_unix: number; event: string; detail: Record<string, unknown>; chain_ok?: boolean }
interface TrustEntry { sha256: string; name: string; path: string; trusted_at_unix: number }
interface Settings {
  usb_protection: boolean; usb_mode: UsbMode; download_protection: boolean;
  download_mode: DownloadMode; engine_on_download: boolean;
  copy_protection: boolean; auto_update: boolean; light_mode: boolean; keep_warm_minutes: number;
  autostart: boolean; context_menu: boolean; first_run_done: boolean; language: string;
  ml_mode: MlMode;
}
interface DownloadAlert { finding: Finding; auto_quarantined: boolean }
interface UpdateInfo {
  version: string; current_version: string; notes: string | null;
  date: string | null; channel: string;
}
interface LastScan {
  root: string; kind: string; finished_at_unix: number; scanned_files: number;
  danger_count: number; caution_count: number; findings_count: number;
  cancelled: boolean; cleaned_unhidden: number;
}
interface AppStateView {
  settings: Settings; last_scan: LastScan | null;
  state: StateKey; state_reason: string; scanning: boolean; quarantine_count: number;
  pack: PackInfo; engine: EngineStatus;
  channel: string; app_version: string; mangcopy_detected: boolean;
}
interface Diagnostics {
  app_version: string; channel: string; app_ram_mb: number | null;
  cache_entries: number; cache_bytes: number;
  pack_version: string | null; pack_age_days: number | null; pack_signed: boolean;
  engine_state: string; engine_version: string | null; quarantine_count: number;
  ml_mode: string; ml_models: string[];
}
interface Progress { scanned_files: number; total_files?: number; scanned_dirs: number; findings: number; current_path: string }
interface Drive { path: string; label: string }
interface EjectResult { drive: string; status: string; detail: string | null }

const fmt = (tpl: string, vars: Record<string, string | number>) =>
  tpl.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));


const fmtSpeed = (kbps: number | null) =>
  kbps === null ? "…" : kbps >= 1024 ? `${(kbps / 1024).toFixed(1)} MB/s` : `${kbps} KB/s`;
const fmtEta = (secs: number | null) =>
  secs === null ? "…" : `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;

// Turn raw backend/OS errors into plain language. Unknown errors keep
// the original text in parentheses so beta reports stay debuggable.
type Messages = typeof import("./i18n/id.json");
const plainError = (e: unknown, t: Messages): string => {
  const raw = String(e);
  const m = raw.toLowerCase();
  if (m.includes("scan already running")) return t.errors.scanRunning;
  if (m === "light_mode" || m.includes("light_mode")) return t.errors.lightMode;
  if (m.includes("no quick-scan targets")) return t.errors.noTargets;
  if (m.includes("cannot trust a folder")) return t.errors.trustFolder;
  if (m.includes("os error 2") || m.includes("cannot find the file") || m.includes("no such file")) return t.errors.notFound;
  if (m.includes("os error 5") || m.includes("access is denied") || m.includes("permission denied")) return t.errors.accessDenied;
  if (m.includes("os error 32") || m.includes("being used by another process")) return t.errors.inUse;
  if (m.includes("os error 10060") || m.includes("timed out") || m.includes("timeout")) return t.errors.timeout;
  if (m.includes("dns") || m.includes("connection") || m.includes("network") || m.includes("ureq")) return t.errors.network;
  return fmt(t.errors.generic, { message: raw });
};

// Mirror of scanner::normalize_group_name: collapse copies/versions.
const normalizeGroupName = (name: string): string => {
  const lower = name.toLowerCase();
  let stem = lower.includes(".") ? lower.slice(0, lower.lastIndexOf(".")) : lower;
  stem = stem.replace(/ \(\d+\)$/, "");
  return stem.split(/[-_ .]/).filter((tok) => {
    if (!tok) return false;
    if (["x64", "x86", "arm64", "win64", "win32"].includes(tok)) return true;
    const t = tok.startsWith("v") ? tok.slice(1) : tok;
    const versionish = /^\d+$/.test(t) || /^debug\d*$/.test(tok);
    return !versionish;
  }).join("-");
};

export default function App() {
  const [pref, setPref] = useState<LanguagePref>(() => loadPref());
  const [tab, setTab] = useState<Tab>("home");
  const [appState, setAppState] = useState<AppStateView | null>(null);
  const [scanPath, setScanPath] = useState("");
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<Progress | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [cleanMsg, setCleanMsg] = useState<string | null>(null);
  const [usbPrompt, setUsbPrompt] = useState<Drive | null>(null);
  const [drives, setDrives] = useState<Drive[]>([]);
  const [ejectResult, setEjectResult] = useState<EjectResult | null>(null);
  const [ejecting, setEjecting] = useState<string | null>(null);
  const [vault, setVault] = useState<QuarantineItem[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [vaultMsg, setVaultMsg] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "restore" | "delete"; item: QuarantineItem } | null>(null);
  const [packPercent, setPackPercent] = useState<number | null>(null);
  const [dbMsg, setDbMsg] = useState<string | null>(null);
  const [engineMsg, setEngineMsg] = useState<string | null>(null);
  const [deepStage, setDeepStage] = useState<string | null>(null);
  const [warmStage, setWarmStage] = useState<string | null>(null);
  const [deepElapsed, setDeepElapsed] = useState(0);
  const deepStartRef = useRef<number | null>(null);
  const [downloadAlert, setDownloadAlert] = useState<DownloadAlert | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updatePercent, setUpdatePercent] = useState<number | null>(null);
  const [expandedReasons, setExpandedReasons] = useState<Set<string>>(new Set());
  const [expandedDupes, setExpandedDupes] = useState<Set<string>>(new Set());
  const [findingFilter, setFindingFilter] = useState<"all" | "danger" | "caution">("all");
  const [trusted, setTrusted] = useState<TrustEntry[]>([]);
  const [trustMsg, setTrustMsg] = useState<string | null>(null);
  const [trustAllConfirm, setTrustAllConfirm] = useState<Finding[] | null>(null);
  const [logMsg, setLogMsg] = useState<string | null>(null);
  const [diag, setDiag] = useState<Diagnostics | null>(null);
  const [diagMsg, setDiagMsg] = useState<string | null>(null);
  const [modal, setModal] = useState<null | "trusted" | "findings" | "about" | "changelog" | "credits">(null);
  const [splash, setSplash] = useState<null | { stage: string; version: string }>(null);
  const [menuOpen, setMenuOpen] = useState<null | "file" | "scan" | "tools" | "help">(null);
  const [trustSearch, setTrustSearch] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [revokeAllConfirm, setRevokeAllConfirm] = useState(false);
  const pathInputRef = useRef<HTMLInputElement | null>(null);
  const locale = resolveLocale(pref);
  const t = useMemo(() => messages[locale], [locale]);
  const state: StateKey = scanning ? "scan" : appState?.state ?? "warn";
  const last = appState?.last_scan ?? null;
  const settings = appState?.settings ?? null;
  const scanningRef = useRef(false);
  scanningRef.current = scanning;
  const settingsRef = useRef<Settings | null>(null);
  settingsRef.current = settings;

  useEffect(() => { document.documentElement.lang = locale; document.title = t.app.title; }, [locale, t]);
  // Elapsed timer while the engine loads/scans, so the wait is legible.
  useEffect(() => {
    if (!deepStage && !(warmStage && warmStage !== "ready")) return;
    if (deepStartRef.current === null) deepStartRef.current = Date.now();
    const id = setInterval(() => {
      if (deepStartRef.current) setDeepElapsed(Math.floor((Date.now() - deepStartRef.current) / 1000));
    }, 500);
    return () => clearInterval(id);
  }, [deepStage, warmStage]);
  // Warm-start: opening the Scan tab begins the clamd database load
  // in the background; leaving cancels an unfinished warm-up.
  useEffect(() => {
    if (tab !== "scan") return;
    deepStartRef.current = Date.now(); setDeepElapsed(0);
    void invoke("warm_engine").catch(() => { /* no engine / light mode */ });
    return () => { void invoke("cancel_warm_engine").catch(() => {}); setWarmStage(null); };
  }, [tab]);

  const refreshState = useCallback(async () => {
    try { setAppState(await invoke<AppStateView>("get_app_state")); } catch { /* browser dev */ }
  }, []);

  const updateSettings = useCallback(async (patch: Partial<Settings>) => {
    setAppState((prev) => prev ? { ...prev, settings: { ...prev.settings, ...patch } } : prev);
    try {
      const next = await invoke<AppStateView>("update_settings", {
        settings: { ...(settings as Settings), ...patch },
      });
      setAppState(next);
    } catch { /* browser dev */ }
  }, [settings]);

  const changePref = (p: LanguagePref) => {
    setPref(p); savePref(p);
    // Keep backend (tray) language in sync with the resolved locale.
    void updateSettings({ language: resolveLocale(p) });
  };

  const runScanCommand = useCallback(async (cmd: string, args: Record<string, unknown>) => {
    if (scanningRef.current) return;
    setScanning(true); setScanError(null); setCleanMsg(null); setProgress(null); setExpandedReasons(new Set());
    setTab("scan");
    try {
      const r = await invoke<ScanReport>(cmd, args);
      setReport(r);
      // Danger-first view when danger exists, else everything.
      setFindingFilter(r.danger_count > 0 ? "danger" : "all");
      if (r.findings.length > 0) setModal("findings");
    } catch (e) {
      const msg = String(e);
      setScanError(msg.includes("engine_connection_failed")
        ? fmt(t.scanReal.deepConnFailed, { message: msg.replace(/^.*engine_connection_failed:\s*/, "") })
        : fmt(t.scanReal.error, { message: plainError(e, t) }));
    } finally {
      setScanning(false);
      void refreshState();
    }
  }, [t, refreshState]);

  const scanUsbDrive = useCallback((drive: string) =>
    runScanCommand("scan_usb", { drive }), [runScanCommand]);

  const refreshDrives = useCallback(async () => {
    try { setDrives(await invoke<Drive[]>("list_removable_drives")); }
    catch { /* browser dev */ }
  }, []);

  // Plain-language eject outcome, rendered from the stored result
  // so it always follows the current UI language; raw OS detail
  // only appended on hard failure so beta reports stay debuggable.
  const ejectText = (r: EjectResult): string => {
    const vars = { drive: r.drive };
    return r.status === "ejected" ? fmt(t.eject.success, vars)
      : r.status === "in_use" ? fmt(t.eject.inUse, vars)
      : r.status === "refused" ? fmt(t.eject.refused, vars)
      : r.status === "not_found" ? fmt(t.eject.notFound, vars)
      : r.status === "not_removable" ? fmt(t.eject.notRemovable, vars)
      : r.status === "unsupported" ? t.eject.unsupported
      : r.status === "busy" ? t.eject.busy
      : r.status === "invalid" ? t.eject.invalid
      : fmt(t.eject.failed, vars) + (r.detail ? ` (${r.detail})` : "");
  };
  const showEjectResult = useCallback((r: EjectResult) => {
    setEjectResult(r);
    if (r.status === "ejected") setModal(null);
  }, []);

  const ejectDrive = useCallback(async (drive: Drive) => {
    if (ejecting) return;
    setEjecting(drive.label);
    setEjectResult(null);
    try {
      const r = await invoke<EjectResult>("eject_usb_drive", { drive: drive.path });
      showEjectResult(r);
    } catch (e) {
      showEjectResult({ drive: drive.label, status: "failed", detail: plainError(e, t) });
    } finally {
      setEjecting(null);
      void refreshDrives();
    }
  }, [ejecting, showEjectResult, refreshDrives, t]);

  // Native folder picker; manual paste in the path field still works.
  const pickFolder = useCallback(async () => {
    try {
      const picked = await openDialog({
        directory: true, multiple: false,
        title: t.scanReal.pathLabel,
        defaultPath: scanPath.trim() || undefined,
      });
      if (typeof picked === "string" && picked) setScanPath(picked);
    } catch { /* cancelled / browser dev: keep typed path */ }
  }, [t, scanPath]);

  useEffect(() => {
    void refreshState();
    void refreshDrives();
    // Explorer context menu first launch: scan the forwarded target.
    invoke<string | null>("take_pending_scan")
      .then((path) => { if (path) void runScanCommand("scan_path", { path }); })
      .catch(() => { /* browser dev */ });
    // OTA check on start: prompt only, never auto-download.
    invoke<UpdateInfo | null>("check_app_update")
      .then((u) => { if (u) setUpdateInfo(u); })
      .catch(() => { /* offline / no release yet: stay silent */ });
    const unlisteners: Array<Promise<() => void>> = [
      listen<AppStateView>("app-state", (e) => setAppState(e.payload)),
      listen<Progress>("scan-progress", (e) => setProgress(e.payload)),
      listen<number | null>("pack-progress", (e) => setPackPercent(e.payload)),
      listen<string>("deep-scan-stage", (e) => setDeepStage(e.payload)),
      listen<string>("engine-warm-stage", (e) => setWarmStage(e.payload)),
      listen("tray-quick-scan", () => { void runScanCommand("scan_quick", {}); }),
      listen<string>("context-scan", (e) => { void runScanCommand("scan_path", { path: e.payload }); }),
      listen<DownloadAlert>("download-alert", (e) => setDownloadAlert(e.payload)),
      listen<number | null>("update-progress", (e) => setUpdatePercent(e.payload)),
      listen<Drive>("usb-inserted", (e) => {
        // Mode is enforced backend-side too; here we prompt or auto-scan.
        const mode = settingsRef.current?.usb_mode ?? "ask";
        if (mode === "auto") void scanUsbDrive(e.payload.path);
        else if (mode === "ask") setUsbPrompt(e.payload);
      }),
      listen<Drive[]>("usb-drives-changed", (e) => setDrives(e.payload)),
      listen<EjectResult>("usb-eject-result", (e) => showEjectResult(e.payload)),
    ];
    return () => { unlisteners.forEach((p) => void p.then((f) => f())); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Mini splash: manual launch / first run / after update only.
  // Backend gate (launch_info) returns show_splash=false on the
  // silent autostart boot, so tray boot never flashes it.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const info = await invoke<{ show_splash: boolean; version: string }>("launch_info");
        if (!info.show_splash || cancelled) return;
        setSplash({ stage: "checking", version: info.version });
        const started = Date.now();
        const result = await Promise.race([
          invoke<string>("splash_db_check"),
          new Promise<string>((r) => setTimeout(() => r("offline"), 20000)),
        ]).catch(() => "offline");
        if (cancelled) return;
        setSplash({ stage: result, version: info.version });
        const wait = Math.max(450, 1100 - (Date.now() - started));
        setTimeout(() => { if (!cancelled) setSplash(null); }, wait);
      } catch { /* browser dev: no splash */ }
    })();
    return () => { cancelled = true; };
  }, []);

  // Sync resolved locale to backend once settings load (tray language).
  const localeSynced = useRef(false);
  useEffect(() => {
    if (settings && !localeSynced.current) {
      localeSynced.current = true;
      if (settings.language !== locale) void updateSettings({ language: locale });
    }
  }, [settings, locale, updateSettings]);

  const refreshVault = useCallback(async () => {
    try {
      setVault(await invoke<QuarantineItem[]>("list_quarantine"));
      setAudit(await invoke<AuditEntry[]>("list_audit", { limit: 15 }));
    } catch { /* browser dev */ }
  }, []);
  useEffect(() => { if (tab === "quarantine") void refreshVault(); }, [tab, refreshVault]);

  const runClean = async () => {
    if (!report) return;
    try {
      const c = await invoke<CleanReport>("clean_findings", {
        ids: report.findings.map((f) => f.id), dryRun: false,
      });
      setCleanMsg(fmt(t.scanReal.cleanResult, { unhidden: c.unhidden, quarantined: c.quarantined, skipped: c.skipped }));
      setReport((prev) => recount(prev, (prev?.findings ?? []).filter((f) => f.verdict === "hati_hati" && f.action !== "unhide")));
      void refreshState();
    } catch (e) {
      setScanError(fmt(t.scanReal.error, { message: plainError(e, t) }));
    }
  };
  const quarantineOne = async (f: Finding) => {
    try {
      await invoke("quarantine_finding", { id: f.id });
      setReport((prev) => recount(prev, (prev?.findings ?? []).filter((x) => x.id !== f.id)));
      setCleanMsg(fmt(t.scanReal.quarantinedItem, { name: f.name }));
      void refreshState(); void refreshVault();
    } catch (e) { setScanError(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  const recount = (prev: ScanReport | null, findings: Finding[]): ScanReport | null =>
    prev ? { ...prev, findings,
      danger_count: findings.filter((f) => f.verdict === "berbahaya").length,
      caution_count: findings.filter((f) => f.verdict === "hati_hati").length } : prev;
  const trustOne = async (f: Finding) => {
    try {
      await invoke("trust_finding", { id: f.id });
      setReport((prev) => recount(prev, (prev?.findings ?? []).filter((x) => x.id !== f.id)));
      setCleanMsg(fmt(t.scanReal.trustedItem, { name: f.name }));
      void refreshState(); void refreshTrusted();
    } catch (e) { setScanError(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  const trustAll = async (group: Finding[]) => {
    setTrustAllConfirm(null);
    try {
      const n = await invoke<number>("trust_findings", { ids: group.map((f) => f.id) });
      const ids = new Set(group.map((f) => f.id));
      setReport((prev) => recount(prev, (prev?.findings ?? []).filter((x) => !ids.has(x.id))));
      setCleanMsg(fmt(t.scanReal.trustedAll, { count: n }));
      void refreshState(); void refreshTrusted();
    } catch (e) { setScanError(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  // Plain-text debug log Sir can paste into chat: versions, counts,
  // every finding (verdict/reason/path; hash only for danger).
  const buildScanLog = (): string => {
    const lines: string[] = [];
    lines.push("JagaPC scan log");
    lines.push(`time: ${new Date().toISOString()}`);
    lines.push(`app: ${appState?.app_version ?? "?"} (${appState?.channel ?? "?"})`);
    const pk = appState?.pack;
    lines.push(`database: ${pk?.installed ? `${pk.version ?? "?"} signed=${pk.signed} hashes=${pk.total}` : "builtin"}`);
    const en = appState?.engine;
    lines.push(`engine: ${en?.state ?? "?"}${en?.version ? ` ${en.version}` : ""}`);
    lines.push(`trusted files: ${trusted.length}`);
    if (report) {
      lines.push(`roots: ${report.root}`);
      lines.push(`scanned: ${report.scanned_files} files, ${report.scanned_dirs} dirs, skipped ${report.skipped}, cancelled=${report.cancelled}`);
      lines.push(`danger: ${report.danger_count}, caution: ${report.caution_count}, known publisher: ${report.known_publisher_count ?? 0}, vanished: ${report.vanished ?? 0}`);
      lines.push("findings:");
      const ordered = [...report.findings].sort((a, b) =>
        ((a.verdict === "berbahaya" ? 0 : 1) - (b.verdict === "berbahaya" ? 0 : 1)) ||
        ((b.modified_unix ?? 0) - (a.modified_unix ?? 0)));
      for (const f of ordered) {
        lines.push(`- [${f.verdict}] ${f.rule_id} ${f.reason_code} ${f.path}` +
          (f.modified_unix ? ` modified=${new Date(f.modified_unix * 1000).toISOString().slice(0, 10)}` : "") +
          (f.detail ? ` (${f.detail})` : "") +
          (f.verdict === "berbahaya" && f.sha256 ? ` sha256=${f.sha256}` : ""));
      }
      if (report.findings.length === 0) lines.push("- none");
    } else if (last) {
      lines.push(`last scan: ${last.root} files=${last.scanned_files} danger=${last.danger_count} caution=${last.caution_count} cancelled=${last.cancelled}`);
      lines.push("findings: (run a scan first for the full list)");
    } else {
      lines.push("scan: none yet");
    }
    return lines.join("\n");
  };
  const copyScanLog = async () => {
    const text = buildScanLog();
    let copied = false;
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try { copied = document.execCommand("copy"); } catch { copied = false; }
      ta.remove();
    }
    try {
      const path = await invoke<string>("save_scan_log", { text });
      setLogMsg(fmt(copied ? t.scanReal.logCopiedSaved : t.scanReal.logSaved, { path }));
    } catch (e) {
      setLogMsg(copied ? t.scanReal.logCopied : fmt(t.scanReal.error, { message: plainError(e, t) }));
    }
  };
  const refreshTrusted = useCallback(async () => {
    try { setTrusted(await invoke<TrustEntry[]>("list_trusted")); } catch { /* browser dev */ }
  }, []);
  useEffect(() => { if (tab === "settings" || modal === "trusted") void refreshTrusted(); }, [tab, modal, refreshTrusted]);
  useEffect(() => {
    if (tab !== "settings") return;
    invoke<Diagnostics>("get_diagnostics").then(setDiag).catch(() => { /* browser dev */ });
  }, [tab]);
  const copyDiagnostics = async () => {
    if (!diag) return;
    const text = [
      `JagaPC ${diag.app_version} (${diag.channel})`,
      `RAM: ${diag.app_ram_mb === null ? "?" : diag.app_ram_mb.toFixed(1) + " MB"}`,
      `scan cache: ${diag.cache_entries} files, ${Math.round(diag.cache_bytes / 1024)} KB`,
      `database: ${diag.pack_version ?? "builtin"} signed=${diag.pack_signed} age_days=${diag.pack_age_days ?? "?"}`,
      `engine: ${diag.engine_state}${diag.engine_version ? " " + diag.engine_version : ""}`,
      `quarantine: ${diag.quarantine_count}`,
      `ml: mode=${diag.ml_mode} models=${diag.ml_models.join(",") || "none"}`,
    ].join("\n");
    try { await navigator.clipboard.writeText(text); setDiagMsg(t.settings.diagCopied); }
    catch (e) { setDiagMsg(plainError(e, t)); }
  };
  const revokeTrust = async (entry: TrustEntry) => {
    try {
      await invoke("revoke_trust", { sha256: entry.sha256 });
      setTrustMsg(fmt(t.settings.trustRevoked, { name: entry.name }));
      void refreshTrusted();
    } catch (e) { setTrustMsg(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  const vaultAction = async () => {
    if (!confirm) return;
    const { kind, item } = confirm;
    setConfirm(null);
    try {
      if (kind === "restore") {
        const out = await invoke<{ restored_path: string; renamed: boolean }>(
          "restore_quarantine", { id: item.id });
        setVaultMsg(fmt(out.renamed ? t.quarantine.restoredRenamed : t.quarantine.restored,
          { name: item.name, path: out.restored_path }));
      } else {
        await invoke("delete_quarantine", { id: item.id });
        setVaultMsg(fmt(t.quarantine.deleted, { name: item.name }));
      }
      void refreshVault(); void refreshState();
    } catch (e) { setVaultMsg(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  const exportAudit = async () => {
    try {
      const path = await invoke<string>("export_audit");
      setVaultMsg(fmt(t.quarantine.exportDone, { path }));
      void refreshVault();
    } catch (e) { setVaultMsg(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  const updateDatabase = async () => {
    setDbMsg(fmt(t.database.updating, { percent: 0 }));
    try {
      const pack = await invoke<PackInfo>("update_database");
      setDbMsg(fmt(t.database.updated, { version: pack.version ?? "", count: pack.total })
        + (pack.signed ? "" : " " + t.database.unsignedNote));
      void refreshState();
    } catch (e) {
      setDbMsg(fmt(t.database.updateError, { message: plainError(e, t) }));
    } finally { setPackPercent(null); }
  };
  const engineInstall = async () => {
    setEngineMsg(null);
    try {
      const st = await invoke<EngineStatus>("engine_install");
      setEngineMsg(fmt(t.engine.installed, { version: st.version ?? "" }));
    } catch (e) { setEngineMsg(fmt(t.engine.installError, { message: plainError(e, t) })); }
    void refreshState();
  };
  const engineRemove = async () => {
    try {
      await invoke("engine_remove");
      setEngineMsg(t.engine.removed);
    } catch (e) { setEngineMsg(fmt(t.engine.installError, { message: plainError(e, t) })); }
    void refreshState();
  };
  const engineUpdateDb = async () => {
    try {
      await invoke("engine_update_db");
      setEngineMsg(t.engine.dbUpdated);
    } catch (e) { setEngineMsg(fmt(t.engine.installError, { message: plainError(e, t) })); }
    void refreshState();
  };
  const deepScan = async () => {
    if (!scanPath.trim()) { setScanError(t.scanReal.deepNeedPath); return; }
    if (settings?.light_mode) { setScanError(t.scanReal.deepLightMode); return; }
    if (appState?.engine.state !== "ready") { setScanError(t.scanReal.deepNotInstalled); return; }
    deepStartRef.current = Date.now(); setDeepElapsed(0); setDeepStage("starting");
    try {
      await runScanCommand("deep_scan", { path: scanPath.trim() });
    } finally { setDeepStage(null); deepStartRef.current = null; }
  };
  const quarantineDownload = async () => {
    if (!downloadAlert) return;
    const f = downloadAlert.finding;
    setDownloadAlert(null);
    try {
      await invoke("quarantine_finding", { id: f.id });
      setCleanMsg(fmt(t.scanReal.quarantinedItem, { name: f.name }));
      void refreshState(); void refreshVault();
    } catch (e) { setScanError(fmt(t.quarantine.error, { message: plainError(e, t) })); }
  };
  const trustDownload = async () => {
    if (!downloadAlert) return;
    const f = downloadAlert.finding;
    setDownloadAlert(null);
    try {
      await invoke("trust_finding", { id: f.id });
      setCleanMsg(fmt(t.scanReal.trustedItem, { name: f.name }));
    } catch (e) { setScanError(fmt(t.quarantine.error, { message: plainError(e, t) })); }
    void refreshState();
  };
  const keepDownload = async () => {
    if (!downloadAlert) return;
    const id = downloadAlert.finding.id;
    setDownloadAlert(null);
    try { await invoke("dismiss_download_alert", { id }); } catch { /* dev */ }
    void refreshState();
  };
  const checkUpdate = async () => {
    setCheckingUpdate(true);
    setUpdateMsg(t.settings.checkingUpdate);
    try {
      const u = await invoke<UpdateInfo | null>("check_app_update");
      if (u) { setUpdateInfo(u); setUpdateDismissed(false); setUpdateMsg(null); }
      else { setUpdateInfo(null); setUpdateMsg(t.settings.updateUpToDate); }
    } catch (e) {
      setUpdateMsg(fmt(t.settings.updateError, { message: plainError(e, t) }));
    } finally {
      setCheckingUpdate(false);
    }
  };
  const installUpdate = async () => {
    setUpdatePercent(0);
    setUpdateMsg(null);
    try {
      await invoke("install_app_update"); // restarts the app on success
      setUpdateMsg(t.settings.updateInstalling);
    } catch (e) {
      setUpdatePercent(null);
      setUpdateMsg(fmt(t.settings.updateError, { message: plainError(e, t) }));
    }
  };
  const fmtDate = (unix: number) =>
    new Intl.DateTimeFormat(locale === "id" ? "id-ID" : "en-GB",
      { dateStyle: "medium", timeStyle: "short" }).format(new Date(unix * 1000));
  const reasonText = (code: string) => {
    const key = code.replace("reason.", "") as keyof typeof t.reason;
    return t.reason[key] ?? code;
  };

  const warnText = () => {
    const reason = appState?.state_reason ?? "never_scanned";
    const caution = last?.caution_count ?? 0;
    switch (reason) {
      case "usb_off": return { reason: t.warnReason.usbOff, detail: t.warnReason.usbOffDetail };
      case "caution_found": return {
        reason: fmt(t.warnReason.cautionFound, { caution }),
        detail: fmt(t.warnReason.cautionFoundDetail, { caution }),
      };
      case "scan_cancelled": return { reason: t.warnReason.scanCancelled, detail: t.warnReason.scanCancelledDetail };
      case "download_danger": return { reason: t.warnReason.downloadDanger, detail: t.warnReason.downloadDangerDetail };
      case "download_caution": return { reason: t.warnReason.downloadCaution, detail: t.warnReason.downloadCautionDetail };
      case "database_stale": return { reason: t.warnReason.databaseStale, detail: t.warnReason.databaseStaleDetail };
      default: return { reason: t.warnReason.neverScanned, detail: t.warnReason.neverScannedDetail };
    }
  };
  const vars = {
    root: last?.root ?? report?.root ?? "",
    files: progress?.scanned_files ?? last?.scanned_files ?? 0,
    total: progress?.total_files ?? 0,
    percent: progress?.total_files ? Math.floor((progress.scanned_files / progress.total_files) * 100) : 0,
    findings: progress?.findings ?? last?.findings_count ?? 0,
    danger: last?.danger_count ?? 0,
    caution: last?.caution_count ?? 0,
    ...warnText(),
  };
  const s = {
    lamp: fmt(t.state[state].lamp, vars),
    lampSub: fmt(t.state[state].lampSub, vars),
    alertTitle: fmt(t.state[state].alertTitle, vars),
    alertBody: fmt(t.state[state].alertBody, vars),
    status: fmt(t.state[state].status, vars),
    threat: fmt(t.state[state].threat, vars),
  };
  const badgeCount = appState?.quarantine_count ?? vault.length;
  const filledSegments = progress
    ? progress.total_files
      ? Math.min(24, Math.floor((progress.scanned_files / progress.total_files) * 24))
      : Math.min(24, Math.floor(progress.scanned_files / 25) % 25)
    : 0;

  const engineSub = () => {
    const e = appState?.engine;
    if (!e || e.state === "not_installed") return t.protection.engineMissing;
    if (e.state === "downloading") {
      if (e.message === "unpack") return t.protection.engineStageUnpack;
      if (e.message === "database") return t.protection.engineStageDatabase;
      return t.protection.engineStageDownload;
    }
    if (!e.version) return t.protection.engineReady;
    const base = e.source === "system"
      ? fmt(t.protection.engineSystem, { version: e.version })
      : fmt(t.protection.engineReadyVersion, { version: e.version });
    return e.update_available
      ? `${base} · ${fmt(t.protection.engineUpdateAvailable, { version: e.latest_version })}`
      : base;
  };
  const pack = appState?.pack;
  const databaseStatus = !pack?.installed
    ? t.statusbar.database
    : pack.signed
      ? fmt(t.statusbar.databasePack, { version: pack.version ?? "", count: pack.total })
      : fmt(t.statusbar.databaseUnsigned, { version: pack.version ?? "" });
  const engineStatusText = appState?.engine.state === "ready"
    ? (appState.engine.version
      ? fmt(t.statusbar.engineReady, { version: appState.engine.version })
      : t.statusbar.engineReadyNoVersion)
    : appState?.engine.state === "downloading"
      ? fmt(t.statusbar.engineDownloading, { percent: appState.engine.downloading_percent ?? 0, speed: fmtSpeed(appState.engine.downloading_speed_kbps), eta: fmtEta(appState.engine.downloading_eta_secs), connections: appState.engine.downloading_connections ?? 1 })
      : t.statusbar.engine;

  const ageText = (f: Finding): string | null => {
    if (!f.modified_unix) return null;
    const days = Math.max(0, Math.floor((Date.now() / 1000 - f.modified_unix) / 86400));
    if (days === 0) return t.scanReal.ageToday;
    if (days === 1) return t.scanReal.ageYesterday;
    if (days < 7) return fmt(t.scanReal.ageDays, { count: days });
    if (days < 30) return fmt(t.scanReal.ageWeeks, { count: Math.max(1, Math.floor(days / 7)) });
    if (days < 365) return fmt(t.scanReal.ageMonths, { count: Math.max(1, Math.floor(days / 30)) });
    return fmt(t.scanReal.ageYears, { count: Math.max(1, Math.floor(days / 365)) });
  };
  const findingRow = (f: Finding) => (
    <tr key={f.id}><td><b>{f.name}</b>{ageText(f) && <> <small>· {ageText(f)}</small></>}<br /><small>{f.path}</small></td>
      <td>{reasonText(f.reason_code)}{f.detail && <><br /><small>{f.detail}</small></>}</td>
      <td className={f.verdict === "berbahaya" ? "red" : "amber"}>
        <b>{t.scanReal.verdict[f.verdict]}</b>
        {!f.is_dir && (<span className="actions">
          {f.verdict === "hati_hati" && f.action !== "unhide" && (
            <button className="btn sm" onClick={() => void quarantineOne(f)}>
              <BtnIcon name="lock" />{t.scanReal.quarantineItem}</button>)}
          <button className="btn sm" onClick={() => void trustOne(f)}>
            {t.scanReal.trustItem}</button>
        </span>)}
      </td></tr>
  );
  const sortedFindings = [...(report?.findings ?? [])]
    .filter((f) => !findingSearch.trim() ||
      `${f.name} ${f.path}`.toLowerCase().includes(findingSearch.trim().toLowerCase()))
    .sort((a, b) =>
    ((a.verdict === "berbahaya" ? 0 : 1) - (b.verdict === "berbahaya" ? 0 : 1)) ||
    ((b.modified_unix ?? 0) - (a.modified_unix ?? 0)));
  const dangerFindings = sortedFindings.filter((f) => f.verdict === "berbahaya");
  const cautionFindings = sortedFindings.filter((f) => f.verdict === "hati_hati");
  // Caution grouped per reason: one summary row per reason, expandable.
  const cautionGroups = (() => {
    const groups = new Map<string, Finding[]>();
    for (const f of cautionFindings) {
      const list = groups.get(f.reason_code) ?? [];
      list.push(f);
      groups.set(f.reason_code, list);
    }
    return [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
  })();
  const topReasons = (() => {
    const counts = new Map<string, number>();
    for (const f of sortedFindings) counts.set(f.reason_code, (counts.get(f.reason_code) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3)
      .map(([code, n]) => `${reasonText(code)} (${n})`).join(" · ");
  })();
  const toggleReason = (code: string) => setExpandedReasons((prev) => {
    const next = new Set(prev);
    if (next.has(code)) next.delete(code); else next.add(code);
    return next;
  });
  const findingsTable = report && report.findings.length > 0 && (<>
    {trustAllConfirm && (
      <div className="alert warn">
        <div className="ic"><LampIcon state="warn" /></div>
        <div>
          <b>{fmt(t.scanReal.trustAllConfirm, { count: trustAllConfirm.length })}</b>
          <div className="actions" style={{ marginTop: 8 }}>
            <button className="btn primary" onClick={() => void trustAll(trustAllConfirm)}>
              {t.quarantine.confirmYes}</button>
            <button className="btn" onClick={() => setTrustAllConfirm(null)}>
              {t.quarantine.confirmNo}</button>
          </div>
        </div>
      </div>)}
    <div className="chk"><span className="tx"><small>
      {fmt(t.scanReal.topReasons, { reasons: topReasons })}</small></span></div>
    <div className="actions" role="group" aria-label={t.scanReal.filterLabel}>
      <button className={`btn sm${findingFilter === "all" ? " primary" : ""}`}
        onClick={() => setFindingFilter("all")}>
        {fmt(t.scanReal.filterAll, { count: sortedFindings.length })}</button>
      <button className={`btn sm${findingFilter === "danger" ? " primary" : ""}`}
        onClick={() => setFindingFilter("danger")}>
        {fmt(t.scanReal.filterDanger, { count: dangerFindings.length })}</button>
      <button className={`btn sm${findingFilter === "caution" ? " primary" : ""}`}
        onClick={() => setFindingFilter("caution")}>
        {fmt(t.scanReal.filterCaution, { count: cautionFindings.length })}</button>
    </div>
    <div className="tblwrap"><table>
      <thead><tr><th>{t.scanReal.colFile}</th><th>{t.scanReal.colReason}</th><th>{t.scanReal.colVerdict}</th></tr></thead>
      <tbody>
        {findingFilter !== "caution" && dangerFindings.map(findingRow)}
        {findingFilter !== "danger" && cautionGroups.map(([code, group]) => {
          const expanded = expandedReasons.has(code) || group.length === 1;
          return (<Fragment key={code}>
            {group.length > 1 && (
              <tr>
                <td><b>{fmt(t.scanReal.reasonGroup, { reason: reasonText(code), count: group.length })}</b>
                  {code === "reason.unknownExecutable" && <><br /><small>{t.scanReal.unknownGroupSub}</small></>}</td>
                <td>{reasonText(code)}</td>
                <td className="amber"><b>{t.scanReal.verdict.hati_hati}</b><br />
                  <span className="actions">
                  <button className="btn sm" onClick={() => toggleReason(code)}>
                    {expanded ? t.scanReal.hideUnknown : t.scanReal.showUnknown}</button>
                  {(code === "reason.unknownExecutable" || code === "reason.ownInstaller") && (
                    <button className="btn sm" onClick={() => setTrustAllConfirm(group)}>
                      {fmt(t.scanReal.trustAll, { count: group.length })}</button>)}
                  </span>
                </td></tr>)}
            {expanded && (() => {
              const subs = new Map<string, Finding[]>();
              for (const f of group) {
                const k = normalizeGroupName(f.name);
                const list = subs.get(k) ?? []; list.push(f); subs.set(k, list);
              }
              return [...subs.entries()].map(([k, sub]) => {
                if (sub.length === 1) return findingRow(sub[0]);
                const key = `${code}:${k}`;
                const open = expandedDupes.has(key);
                return (<Fragment key={key}>
                  <tr>
                    <td><b>{fmt(t.scanReal.dupGroup, { name: sub[0].name, count: sub.length })}</b>
                      {ageText(sub[0]) && <> <small>· {ageText(sub[0])}</small></>}
                      <br /><small>{t.scanReal.dupGroupSub}</small></td>
                    <td>{reasonText(code)}</td>
                    <td className="amber"><b>{t.scanReal.verdict.hati_hati}</b><br />
                      <span className="actions">
                        <button className="btn sm" onClick={() => setExpandedDupes((prev) => {
                          const next = new Set(prev);
                          if (next.has(key)) next.delete(key); else next.add(key);
                          return next;
                        })}>{open ? t.scanReal.hideUnknown : t.scanReal.showUnknown}</button>
                        <button className="btn sm" onClick={() => setTrustAllConfirm(sub)}>
                          {fmt(t.scanReal.trustAll, { count: sub.length })}</button>
                      </span></td></tr>
                  {open && sub.map(findingRow)}
                </Fragment>);
              });
            })()}
          </Fragment>);
        })}
      </tbody></table></div>
  </>);

  const scanFirstUsb = async () => {
    try {
      const found = await invoke<Drive[]>("list_removable_drives");
      setDrives(found);
      if (found.length === 0) { setScanError(t.usbPrompt.noDrive); setTab("scan"); }
      else void scanUsbDrive(found[0].path);
    } catch (e) { setScanError(fmt(t.scanReal.error, { message: plainError(e, t) })); }
  };
  const openExternal = async (url: string) => {
    try { await invoke("open_url", { url }); }
    catch { window.open(url, "_blank"); }
  };
  const revokeAllTrust = async () => {
    setRevokeAllConfirm(false);
    for (const entry of trusted) {
      try { await invoke("revoke_trust", { sha256: entry.sha256 }); } catch { /* continue */ }
    }
    void refreshTrusted();
  };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setModal(null); setMenuOpen(null); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  // Safe-eject button for one drive; label names the drive when
  // several could be present, plain task wording otherwise.
  const ejectButton = (drive: Drive, withDrive: boolean) => (
    <button className="btn" disabled={scanning || ejecting !== null}
      onClick={() => void ejectDrive(drive)}>
      <BtnIcon name="eject" />{ejecting === drive.label
        ? t.eject.ejecting
        : withDrive ? fmt(t.eject.buttonDrive, { drive: drive.label }) : t.eject.button}
    </button>
  );
  // The removable drive the current report belongs to (scan root on
  // that drive), when it is still plugged in.
  const reportDrive = report
    ? drives.find((d) => report.root.toUpperCase().startsWith(d.label))
    : undefined;
  const scanButtons = (
    <div className="actions">
      <button className="btn primary" disabled={scanning} onClick={() => void scanFirstUsb()}>
        <BtnIcon name="usb" />{t.actions.scanUsb}
      </button>
      <button className="btn" disabled={scanning} onClick={() => void runScanCommand("scan_quick", {})}>
        <BtnIcon name="pc" />{t.actions.scanQuick}
      </button>
      <button className="btn" disabled={packPercent !== null} onClick={() => void updateDatabase()}>
        <BtnIcon name="db" />{packPercent !== null
          ? fmt(t.database.updating, { percent: packPercent })
          : t.actions.updateDb}
      </button>
    </div>
  );

  return (
    <div className="win">
      {splash && (
        <div className="splashwrap" role="status" aria-live="polite">
          <div className="splashcard">
            <div className="splashhead">
              <ShieldJ size={38} />
              <div><div className="splashname">{t.app.name}</div>
              <div className="splashtag">{t.splash.tagline}</div></div>
              <div className="splashver">v{splash.version}</div>
            </div>
            <div className="splashbody">
              <div className="splashtitle">{t.splash.title}</div>
              <div className="splashbar"><i style={{ width: `${splash.stage === "checking" ? (packPercent ?? 18) : 100}%` }} /></div>
              <div className="splashstage">{splash.stage === "checking"
                ? (packPercent !== null && packPercent > 0
                    ? fmt(t.splash.downloading, { percent: packPercent })
                    : t.splash.checking)
                : (t.splash as Record<string, string>)[splash.stage] ?? t.splash.current}</div>
            </div>
          </div>
        </div>
      )}
      <div className="menu" onMouseLeave={() => setMenuOpen(null)}>
        {([
          ["file", t.menu.file, [
            [t.menu.scanFolder, () => { setTab("scan"); void pickFolder(); }],
            [t.menu.quarantine, () => setTab("quarantine")],
            [t.menu.quit, () => void exit(0)],
          ]],
          ["scan", t.menu.scan, [
            [t.menu.scanQuick, () => void runScanCommand("scan_quick", {})],
            [t.menu.scanUsb, () => void scanFirstUsb()],
            ...drives.map((d): [string, () => void] => [
              fmt(t.eject.buttonDrive, { drive: d.label }),
              () => void ejectDrive(d),
            ]),
            [t.menu.deepScan, () => { setTab("scan"); void deepScan(); }],
            [t.menu.updateDb, () => void updateDatabase()],
          ]],
          ["tools", t.menu.tools, [
            [t.menu.trusted, () => setModal("trusted")],
            [t.menu.exportAudit, () => void exportAudit()],
            [t.menu.copyLog, () => void copyScanLog()],
            [t.menu.settings, () => setTab("settings")],
          ]],
          ["help", t.menu.help, [
            [t.menu.betaGuide, () => void openExternal("https://github.com/anggialansori404/JagaPC/blob/main/docs/BETA.md")],
            [t.menu.changelog, () => setModal("changelog")],
            [t.menu.credits, () => setModal("credits")],
            [t.menu.about, () => setModal("about")],
          ]],
        ] as Array<[typeof menuOpen, string, Array<[string, () => void]>]>).map(([key, label, items]) => (
          <span className="menuitem" key={key}>
            <button aria-haspopup="menu" aria-expanded={menuOpen === key}
              onClick={() => setMenuOpen(menuOpen === key ? null : key)}
              onMouseEnter={() => { if (menuOpen) setMenuOpen(key); }}
              onKeyDown={(e) => { if (e.key === "Escape") setMenuOpen(null); }}>
              {label}</button>
            {menuOpen === key && (
              <span className="dropdown" role="menu">
                {items.map(([text, fn]) => (
                  <button key={text} role="menuitem"
                    onClick={() => { setMenuOpen(null); fn(); }}>{text}</button>
                ))}
              </span>)}
          </span>
        ))}
      </div>
      <div className={`head ${state === "ok" ? "" : state}`}>
        <div className="plate"><ShieldJ state={state} size={38} /></div>
        <div><h2>{t.app.name}</h2><p>{t.app.tagline}</p></div>
        <div className="lamp">
          <div className="ic"><LampIcon state={state} /></div>
          <div><b>{s.lamp}</b><span>{s.lampSub}</span></div>
        </div>
      </div>
      <div className="tabs">
        {TABS.map((k) => (
          <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
            {t.tabs[k]}{k === "quarantine" && badgeCount > 0 && <> <span className="badge">{badgeCount}</span></>}
          </button>
        ))}
      </div>

      <div className="body">
        {settings && !settings.first_run_done && (
          <div className="alert ok">
            <div className="ic"><LampIcon state="ok" /></div>
            <div>
              <b>{t.welcome.title}</b>
              <p>{t.welcome.body}</p>
              <div className="actions" style={{ marginTop: 8 }}>
                <button className="btn primary"
                  onClick={() => void updateSettings({ first_run_done: true })}>
                  {t.welcome.start}
                </button>
              </div>
            </div>
          </div>
        )}
        {downloadAlert && (
          <div className={`alert ${downloadAlert.finding.verdict === "berbahaya" ? "bad" : "warn"}`}>
            <div className="ic"><LampIcon state={downloadAlert.finding.verdict === "berbahaya" ? "bad" : "warn"} /></div>
            <div>
              <b>{downloadAlert.auto_quarantined
                ? fmt(t.downloadAlert.autoQuarantined, { name: downloadAlert.finding.name })
                : fmt(downloadAlert.finding.verdict === "berbahaya"
                    ? t.downloadAlert.titleDanger : t.downloadAlert.titleCaution,
                    { name: downloadAlert.finding.name })}</b>
              <p>{reasonText(downloadAlert.finding.reason_code)}
                {downloadAlert.finding.detail && <> · {downloadAlert.finding.detail}</>}
                <br />{downloadAlert.auto_quarantined
                  ? downloadAlert.finding.path
                  : downloadAlert.finding.verdict === "berbahaya"
                    ? t.downloadAlert.bodyDanger : t.downloadAlert.bodyCaution}</p>
              <div className="actions" style={{ marginTop: 8 }}>
                {downloadAlert.auto_quarantined ? (<>
                  <button className="btn" onClick={() => { setDownloadAlert(null); setTab("quarantine"); }}>
                    <BtnIcon name="lock" />{t.actions.viewQuarantine}
                  </button>
                  <button className="btn" onClick={() => setDownloadAlert(null)}>{t.quarantine.confirmYes}</button>
                </>) : (<>
                  <button className="btn danger" onClick={() => void quarantineDownload()}>
                    <BtnIcon name="lock" />{t.downloadAlert.quarantineNow}
                  </button>
                  <button className="btn" onClick={() => void keepDownload()}>
                    {t.downloadAlert.keepFile}
                  </button>
                  <button className="btn" onClick={() => void trustDownload()}>
                    {t.downloadAlert.trustFile}
                  </button>
                </>)}
              </div>
            </div>
          </div>
        )}
        {updateInfo && !updateDismissed && (
          <div className="alert warn">
            <div className="ic"><LampIcon state="warn" /></div>
            <div>
              <b>{fmt(t.settings.updateAvailable, { version: updateInfo.version })}</b>
              {updateInfo.notes && <p>{updateInfo.notes}</p>}
              {updatePercent !== null && (
                <p>{fmt(t.settings.updateDownloading, { percent: updatePercent })}</p>)}
              <div className="actions" style={{ marginTop: 8 }}>
                <button className="btn primary" disabled={updatePercent !== null}
                  onClick={() => void installUpdate()}>
                  <BtnIcon name="db" />{t.actions.updateNow}
                </button>
                <button className="btn" disabled={updatePercent !== null}
                  onClick={() => setUpdateDismissed(true)}>
                  <BtnIcon name="clock" />{t.actions.remindLater}
                </button>
              </div>
            </div>
          </div>
        )}
        {usbPrompt && (
          <div className="alert warn">
            <div className="ic"><LampIcon state="warn" /></div>
            <div>
              <b>{fmt(t.usbPrompt.title, { drive: usbPrompt.label })}</b>
              <p>{t.usbPrompt.body}</p>
              <div className="actions" style={{ marginTop: 8 }}>
                <button className="btn primary" onClick={() => { const d = usbPrompt; setUsbPrompt(null); void scanUsbDrive(d.path); }}>
                  <BtnIcon name="usb" />{t.usbPrompt.scanNow}
                </button>
                <button className="btn" onClick={() => setUsbPrompt(null)}>
                  <BtnIcon name="x" />{t.usbPrompt.ignore}
                </button>
              </div>
            </div>
          </div>
        )}
        {ejectResult && (
          <div className={`alert ${ejectResult.status === "ejected" ? "ok" : "warn"}`}>
            <div className="ic"><LampIcon state={ejectResult.status === "ejected" ? "ok" : "warn"} /></div>
            <div>
              <b>{ejectText(ejectResult)}</b>
              <div className="actions" style={{ marginTop: 8 }}>
                <button className="btn" onClick={() => setEjectResult(null)}>
                  <BtnIcon name="x" />{t.modal.close}
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === "home" && (<>
          <div className={`alert ${state}`}>
            <div className="ic"><LampIcon state={state} /></div>
            <div><b>{s.alertTitle}</b><p>{s.alertBody}</p></div>
          </div>
          {scanning && (<>
            <div className="progress">{Array.from({ length: 24 }, (_, i) => <i key={i} className={i >= filledSegments ? "off" : ""} />)}</div>
            <p className="sub">{fmt(progress?.total_files ? t.scanReal.deepProgressLine : t.scanReal.progressLine, vars)}
              {progress?.current_path && <> · {fmt(t.scanReal.currentPath, { path: progress.current_path })}</>}</p>
            <div className="actions">
              <button className="btn" onClick={() => void invoke("cancel_scan")}>
                <BtnIcon name="stop" />{t.scanReal.cancel}
              </button>
            </div>
          </>)}
          {!scanning && (<>
            <fieldset><legend>{t.protection.legend}</legend>
              <label className="chk">
                <input type="checkbox" checked={settings?.usb_protection ?? true}
                  onChange={(e) => void updateSettings({ usb_protection: e.target.checked })} />
                <span className="tx"><b>{t.protection.usb}</b><small>{t.protection.usbSub}</small></span>
                <span className={`st ${settings?.usb_protection ? "green" : "red"}`}>
                  {settings?.usb_protection ? t.protection.active : t.protection.off}
                </span></label>
              <label className="chk">
                <input type="checkbox" checked={settings?.download_protection ?? true}
                  onChange={(e) => void updateSettings({ download_protection: e.target.checked })} />
                <span className="tx"><b>{t.protection.download}</b><small>{t.protection.downloadSub}</small></span>
                <span className={`st ${settings?.download_protection && settings?.download_mode !== "off" ? "green" : "red"}`}>
                  {settings?.download_protection && settings?.download_mode !== "off"
                    ? t.protection.active : t.protection.off}
                </span></label>
              <div className="chk">
                <span className="tx"><b>{t.protection.copy}</b>
                  <small>{appState?.mangcopy_detected ? t.protection.copySub : t.protection.copySubMissing}</small></span>
                <span className={`st ${appState?.mangcopy_detected ? "green" : "amber"}`}>
                  {appState?.mangcopy_detected ? t.protection.active : t.protection.needsMangCopy}
                </span></div>
              <div className="chk">
                <span className="tx"><b>{t.protection.engine}</b><small>{engineSub()}</small></span>
                <span className={`st ${appState?.engine.state === "ready" ? "green" : "amber"}`}>
                  {appState?.engine.state === "ready" ? t.protection.ready
                    : appState?.engine.state === "downloading" ? fmt(t.protection.engineDownloading, { percent: appState.engine.downloading_percent ?? 0, speed: fmtSpeed(appState.engine.downloading_speed_kbps), eta: fmtEta(appState.engine.downloading_eta_secs), connections: appState.engine.downloading_connections ?? 1 })
                    : t.protection.missing}
                </span></div>
            </fieldset>
            {state === "bad" && report ? (<>
              <div className="actions">
                <button className="btn primary" onClick={() => setModal("findings")}>{t.modal.viewList}</button>
                <button className="btn danger" onClick={runClean}><BtnIcon name="broom" />{t.actions.clean}</button>
                <button className="btn" onClick={() => setTab("quarantine")}><BtnIcon name="lock" />{t.actions.viewQuarantine}</button>
              </div>
              {cleanMsg && <p className="note">{cleanMsg}</p>}
            </>) : scanButtons}
            {dbMsg && <p className="note">{dbMsg}</p>}
            {drives.length > 0 && (
              <fieldset><legend>{t.eject.legend}</legend>
                {drives.map((d) => (
                  <div className="chk" key={d.path}>
                    <span className="tx"><b>{fmt(t.eject.drivePresent, { drive: d.label })}</b>
                      <small>{t.eject.drivePresentSub}</small></span>
                    <span className="st">{ejectButton(d, drives.length > 1)}</span>
                  </div>))}
              </fieldset>)}
            {last && <p className="note">{fmt(t.scanReal.lastScan, {
              root: last.root, files: last.scanned_files,
              danger: last.danger_count, caution: last.caution_count,
            })}</p>}
          </>)}
        </>)}

        {tab === "scan" && (<>
          <fieldset><legend>{t.scanReal.quickLegend}</legend>
            <div className="chk"><span className="tx"><small>{t.scanReal.quickSub}</small></span></div>
            <div className="chk">{scanButtons}
              {drives.length > 1 && (
                <span className="st"><select aria-label={t.usbPrompt.chooseDrive}
                  onChange={(e) => void scanUsbDrive(e.target.value)} defaultValue="">
                  <option value="" disabled>{t.usbPrompt.chooseDrive}</option>
                  {drives.map((d) => <option key={d.path} value={d.path}>{d.label}</option>)}
                </select></span>)}
            </div>
          </fieldset>
          <fieldset><legend>{t.scanReal.legend}</legend>
            <div className="scanpath">
              <label htmlFor="scan-path">{t.scanReal.pathLabel}</label>
              <div className="scanpathrow">
                <input id="scan-path" ref={pathInputRef} className="pathinput" value={scanPath} placeholder={t.scanReal.pathPlaceholder}
                  onChange={(e) => setScanPath(e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Enter" && scanPath.trim()) void runScanCommand("scan_path", { path: scanPath.trim() }); }} />
                <button className="btn" disabled={scanning} onClick={() => void pickFolder()}>
                  <BtnIcon name="folder" />{t.scanReal.browse}
                </button>
                <button className="btn primary" disabled={scanning || !scanPath.trim()}
                  onClick={() => void runScanCommand("scan_path", { path: scanPath.trim() })}>
                  <BtnIcon name="usb" />{scanning ? t.scanReal.scanning : t.scanReal.scanNow}
                </button>
              </div>
            </div>
          </fieldset>
          <fieldset><legend>{t.scanReal.deepLegend}</legend>
            <div className="chk"><span className="tx"><small>{t.scanReal.deepSub}</small></span>
              <span className="st"><button className="btn" disabled={scanning}
                onMouseEnter={() => void invoke("warm_engine").catch(() => {})}
                onClick={() => void deepScan()}>
                <BtnIcon name="pc" />{t.actions.deepScan}</button></span></div>
            {(deepStage || warmStage) && <div className="chk"><span className="tx"><small>
              {fmt(
                deepStage === "database" || warmStage === "database" ? t.scanReal.deepDatabase
                : deepStage === "restarting" ? t.scanReal.deepRestarting
                : deepStage === "scanning" ? t.scanReal.deepScanning
                : deepStage === "ready" || warmStage === "ready" ? t.scanReal.deepReady
                : deepStage?.startsWith("loading") || warmStage?.startsWith("loading") ? t.scanReal.deepLoading
                : t.scanReal.deepStarting,
                { elapsed: `${Math.floor(deepElapsed / 60)}:${String(deepElapsed % 60).padStart(2, "0")}` })}
              {(() => { const d = (deepStage?.startsWith("loading:") ? deepStage.slice(8) : warmStage?.startsWith("loading:") ? warmStage.slice(8) : ""); return d ? <><br /><span style={{ opacity: 0.75 }}>{d}</span></> : null; })()}
            </small></span></div>}
          </fieldset>
          {scanning && (<>
            <div className="progress">{Array.from({ length: 24 }, (_, i) => <i key={i} className={i >= filledSegments ? "off" : ""} />)}</div>
            <p className="sub">{fmt(progress?.total_files ? t.scanReal.deepProgressLine : t.scanReal.progressLine, vars)}
              {progress?.current_path && <> · {fmt(t.scanReal.currentPath, { path: progress.current_path })}</>}</p>
            <div className="actions">
              <button className="btn" onClick={() => void invoke("cancel_scan")}>
                <BtnIcon name="stop" />{t.scanReal.cancel}
              </button>
            </div>
          </>)}
          {scanError && <div className="alert bad"><div className="ic"><LampIcon state="bad" /></div>
            <div><b style={{ whiteSpace: "pre-wrap" }}>{scanError}</b>
            <div className="actions"><button className="btn" onClick={() => void navigator.clipboard.writeText(scanError).catch(() => {})}>
              {t.scanReal.copyLog}</button></div></div></div>}
          {report && !scanning && (<>
            {report.cancelled && <p className="sub">{t.scanReal.cancelled}</p>}
            {(report.vanished ?? 0) > 0 && <p className="sub">{fmt(t.scanReal.vanishedNote, { n: report.vanished ?? 0 })}</p>}
            {(report.cached_files ?? 0) > 0 && <p className="sub">{fmt(t.scanReal.cachedNote, { n: report.cached_files ?? 0 })}</p>}
            <p className="sub">{fmt(t.scanReal.summary, {
              files: report.scanned_files, danger: report.danger_count, caution: report.caution_count,
              known: report.known_publisher_count ?? 0,
            })}</p>
            {report.findings.length === 0
              ? <div className="alert ok"><div className="ic"><LampIcon state="ok" /></div>
                  <div><b>{t.scanReal.noFindings}</b></div></div>
              : <div className="actions">
                  <button className="btn primary" onClick={() => setModal("findings")}>
                    {t.modal.viewList} ({report.findings.length})</button>
                </div>}
            <div className="actions">
              {report.findings.length > 0 && (
                <button className="btn danger" onClick={runClean}>
                  <BtnIcon name="broom" />{t.scanReal.cleanRestore}
                </button>)}
              {/* Flashdisk scan clean (or cleaned): offer safe eject
                  right here, while the drive is still plugged in. */}
              {reportDrive && report.danger_count === 0 && ejectButton(reportDrive, drives.length > 1)}
              <button className="btn" onClick={() => void copyScanLog()}>
                {t.scanReal.copyLog}</button>
            </div>
            {logMsg && <p className="note">{logMsg}</p>}
            {cleanMsg && <p className="note">{cleanMsg}</p>}
          </>)}
        </>)}

        {tab === "quarantine" && (<>
          <h1>{t.quarantine.title}</h1><p className="sub">{t.quarantine.sub}</p>
          {confirm && (
            <div className="alert warn">
              <div className="ic"><LampIcon state="warn" /></div>
              <div>
                <b>{fmt(confirm.kind === "restore" ? t.quarantine.confirmRestore : t.quarantine.confirmDelete,
                  { name: confirm.item.name })}</b>
                <div className="actions" style={{ marginTop: 8 }}>
                  <button className={confirm.kind === "delete" ? "btn danger" : "btn primary"}
                    onClick={() => void vaultAction()}>{t.quarantine.confirmYes}</button>
                  <button className="btn" onClick={() => setConfirm(null)}>{t.quarantine.confirmNo}</button>
                </div>
              </div>
            </div>)}
          {vaultMsg && <p className="note">{vaultMsg}</p>}
          {vault.length === 0
            ? <div className="alert ok"><div className="ic"><LampIcon state="ok" /></div>
                <div><p>{t.quarantine.empty}</p></div></div>
            : <div className="tblwrap"><table>
                <thead><tr><th>{t.quarantine.colFile}</th><th>{t.quarantine.colSource}</th>
                  <th>{t.quarantine.colDate}</th><th>{t.quarantine.colVerdict}</th>
                  <th>{t.quarantine.colAction}</th></tr></thead>
                <tbody>
                  {vault.map((item) => (
                    <tr key={item.id}>
                      <td><b>{item.name}</b><br /><small>{reasonText(item.reason_code)}</small></td>
                      <td><small>{item.original_path}</small></td>
                      <td>{fmtDate(item.quarantined_at_unix)}</td>
                      <td className={item.verdict === "berbahaya" ? "red" : "amber"}>
                        <b>{t.scanReal.verdict[item.verdict as Verdict] ?? item.verdict}</b></td>
                      <td><span className="actions">
                        <button className="btn sm" onClick={() => setConfirm({ kind: "restore", item })}>
                          {t.actions.restore}</button>
                        <button className="btn sm" onClick={() => setConfirm({ kind: "delete", item })}>
                          {t.actions.delete}</button>
                      </span></td>
                    </tr>))}
                </tbody></table></div>}
          <fieldset><legend>{t.quarantine.auditLegend}</legend>
            {audit.some((e) => e.chain_ok === false) && (
              <div className="alert warn"><span className="tx"><small>{t.quarantine.auditBroken}</small></span></div>)}
            {audit.length === 0
              ? <div className="chk"><span className="tx"><small>{t.quarantine.auditEmpty}</small></span></div>
              : audit.map((e, i) => (
                <div className="chk" key={`${e.ts_unix}-${i}`}>
                  <span className="tx"><b>{t.auditEvent[e.event as keyof typeof t.auditEvent] ?? e.event}</b>
                    <small>{String(e.detail.name ?? e.detail.root ?? e.detail.path ?? "")}</small></span>
                  <span className="st">{fmtDate(e.ts_unix)}</span>
                </div>))}
            <div className="actions" style={{ marginTop: 8 }}>
              <button className="btn" onClick={() => void exportAudit()}>{t.actions.exportLog}</button>
            </div>
          </fieldset>
        </>)}


        {tab === "settings" && (<>
          <h1>{t.settings.title}</h1><p className="sub">{t.settings.sub}</p>
          <fieldset><legend>{t.settings.language}</legend>
            <div className="chk"><span className="tx"><b>{t.settings.language}</b><small>{t.settings.languageSub}</small></span>
              <span className="st">
                <select value={pref} onChange={(e) => changePref(e.target.value as LanguagePref)}>
                  <option value="system">{t.settings.langSystem}</option>
                  <option value="id">{t.settings.langId}</option>
                  <option value="en">{t.settings.langEn}</option>
                </select>
              </span></div>
          </fieldset>
          <fieldset><legend>{t.settings.usb}</legend>
            <div className="chk"><span className="tx"><b>{t.settings.usbMode}</b><small>{t.settings.usbModeSub}</small></span>
              <span className="st">
                <select value={settings?.usb_mode ?? "ask"}
                  onChange={(e) => void updateSettings({ usb_mode: e.target.value as UsbMode })}>
                  <option value="ask">{t.settings.usbAsk}</option>
                  <option value="auto">{t.settings.usbAuto}</option>
                  <option value="off">{t.settings.usbOff}</option>
                </select>
              </span></div>
          </fieldset>
          <fieldset><legend>{t.settings.download}</legend>
            <div className="chk"><span className="tx"><b>{t.settings.downloadMode}</b><small>{t.settings.downloadModeSub}</small></span>
              <span className="st">
                <select value={settings?.download_mode ?? "ask"}
                  onChange={(e) => void updateSettings({ download_mode: e.target.value as DownloadMode })}>
                  <option value="ask">{t.settings.downloadAsk}</option>
                  <option value="auto_quarantine">{t.settings.downloadAuto}</option>
                  <option value="off">{t.settings.downloadOff}</option>
                </select>
              </span></div>
            <label className="chk"><input type="checkbox" checked={settings?.engine_on_download ?? false}
              onChange={(e) => void updateSettings({ engine_on_download: e.target.checked })} />
              <span className="tx"><b>{t.settings.engineOnDownload}</b><small>{t.settings.engineOnDownloadSub}</small></span></label>
          </fieldset>
          <fieldset><legend>{t.protection.engine}</legend>
            <div className="chk"><span className="tx"><b>{t.protection.engine}</b><small>{engineSub()}</small></span>
              <span className="st"><span className="actions">
                {appState?.engine.state === "ready" ? (<>
                  {appState.engine.source === "managed" && (<>
                    {appState.engine.update_available && (
                      <button className="btn primary" onClick={() => void engineInstall()}>
                        <BtnIcon name="db" />{fmt(t.actions.updateEngine, { version: appState.engine.latest_version })}</button>)}
                    <button className="btn" onClick={() => void engineUpdateDb()}>
                      <BtnIcon name="db" />{t.actions.updateEngineDb}</button>
                    <button className="btn" onClick={() => void engineRemove()}>
                      <BtnIcon name="x" />{t.actions.removeEngine}</button>
                  </>)}
                </>) : (
                  <button className="btn primary" disabled={appState?.engine.state === "downloading"}
                    onClick={() => void engineInstall()}>
                    <BtnIcon name="db" />{appState?.engine.state === "downloading"
                      ? fmt(t.protection.engineDownloading, { percent: appState.engine.downloading_percent ?? 0, speed: fmtSpeed(appState.engine.downloading_speed_kbps), eta: fmtEta(appState.engine.downloading_eta_secs), connections: appState.engine.downloading_connections ?? 1 })
                      : t.actions.downloadEngine}
                  </button>
                )}
              </span></span></div>
            {engineMsg && <div className="chk"><span className="tx"><small>{engineMsg}</small></span></div>}
            <div className="chk"><span className="tx"><b>{t.settings.keepWarm}</b><small>{t.settings.keepWarmSub}</small></span>
              <span className="st"><select value={settings?.keep_warm_minutes ?? 15}
                onChange={(e) => void updateSettings({ keep_warm_minutes: Number(e.target.value) })}>
                {[5, 15, 30, 60].map((m) => <option key={m} value={m}>{fmt(t.settings.keepWarmMin, { minutes: m })}</option>)}
              </select></span></div>
          </fieldset>
          <fieldset><legend>{t.settings.general}</legend>
            <label className="chk"><input type="checkbox" checked={settings?.auto_update ?? true}
              onChange={(e) => void updateSettings({ auto_update: e.target.checked })} />
              <span className="tx"><b>{t.settings.autoUpdate}</b><small>{t.settings.autoUpdateSub}</small></span></label>
            <label className="chk"><input type="checkbox" checked={settings?.autostart ?? true}
              onChange={(e) => void updateSettings({ autostart: e.target.checked })} />
              <span className="tx"><b>{t.settings.autostart}</b><small>{t.settings.autostartSub}</small></span></label>
            <label className="chk"><input type="checkbox" checked={settings?.context_menu ?? true}
              onChange={(e) => void updateSettings({ context_menu: e.target.checked })} />
              <span className="tx"><b>{t.settings.contextMenu}</b><small>{t.settings.contextMenuSub}</small></span></label>
            <div className="chk"><span className="tx"><b>{t.settings.mlMode}</b><small>{t.settings.mlModeSub}</small></span>
              <span className="st">
                <select value={settings?.ml_mode ?? "shadow"}
                  onChange={(e) => void updateSettings({ ml_mode: e.target.value as MlMode })}>
                  <option value="shadow">{t.settings.mlShadow}</option>
                  <option value="off">{t.settings.mlOff}</option>
                </select>
              </span></div>
            <label className="chk"><input type="checkbox" checked={settings?.light_mode ?? false}
              onChange={(e) => void updateSettings({ light_mode: e.target.checked })} />
              <span className="tx"><b>{t.settings.lightMode}</b><small>{t.settings.lightModeSub}</small></span></label>
          </fieldset>
          <fieldset><legend>{t.settings.trustLegend}</legend>
            <div className="chk"><span className="tx">
              <b>{fmt(t.settings.trustCount, { count: trusted.length })}</b>
              <small>{t.settings.trustSub}</small></span>
              <span className="st"><button className="btn" onClick={() => setModal("trusted")}>
                {t.settings.trustOpen}</button></span></div>
            {trustMsg && <div className="chk"><span className="tx"><small>{trustMsg}</small></span></div>}
          </fieldset>
          <fieldset><legend>{t.settings.about}</legend>
            <div className="chk"><span className="tx"><b>{fmt(t.settings.versionLine, {
              version: appState?.app_version ?? "",
              channel: appState?.channel === "debug" ? t.settings.channelDebug : t.settings.channelRelease,
            })}</b></span>
              <span className="st"><button className="btn" disabled={checkingUpdate} onClick={() => void checkUpdate()}>
                <BtnIcon name="db" />{checkingUpdate ? t.settings.checkingUpdate : t.settings.checkUpdate}</button></span></div>
            {updateInfo && (
              <div className="chk"><span className="tx">
                <b>{fmt(t.settings.updateAvailable, { version: updateInfo.version })}</b>
                {updatePercent !== null && <small>{fmt(t.settings.updateDownloading, { percent: updatePercent })}</small>}
              </span>
              <span className="st"><button className="btn primary" disabled={updatePercent !== null}
                onClick={() => void installUpdate()}>
                <BtnIcon name="db" />{t.actions.updateNow}</button></span></div>)}
            {updateMsg && <div className="chk"><span className="tx"><small>{updateMsg}</small></span></div>}
            <div className="chk"><span className="tx"><b>{t.settings.aboutOpen}</b></span>
              <span className="st"><button className="btn" onClick={() => setModal("about")}>
                {t.settings.trustOpen}</button></span></div>
            <div className="chk"><span className="tx"><b>{t.scanReal.copyLog}</b>
              <small>{t.settings.copyLogSub}</small></span>
              <span className="st"><button className="btn" onClick={() => void copyScanLog()}>
                {t.scanReal.copyLog}</button></span></div>
            {logMsg && <div className="chk"><span className="tx"><small>{logMsg}</small></span></div>}
          </fieldset>
          <fieldset><legend>{t.settings.diagLegend}</legend>
            <div className="chk"><span className="tx"><small>{t.settings.diagSub}</small>
              <small>{diag === null || diag.app_ram_mb === null
                ? t.settings.diagRamUnknown
                : fmt(t.settings.diagRam, { mb: diag.app_ram_mb.toFixed(1) })}</small>
              <small>{fmt(t.settings.diagCache, {
                count: diag?.cache_entries ?? 0,
                kb: Math.round((diag?.cache_bytes ?? 0) / 1024),
              })}</small>
              <small>{diag?.pack_age_days === null || diag?.pack_age_days === undefined
                ? t.settings.diagPackBuiltin
                : fmt(t.settings.diagPackAge, { days: diag.pack_age_days })}</small>
              <small>{fmt(t.settings.diagMl, {
                mode: diag?.ml_mode ?? "shadow",
                models: diag && diag.ml_models.length > 0 ? diag.ml_models.join(", ") : "—",
              })}</small></span>
              <span className="st"><button className="btn" disabled={!diag} onClick={() => void copyDiagnostics()}>
                {t.settings.diagCopy}</button></span></div>
            {diagMsg && <div className="chk"><span className="tx"><small>{diagMsg}</small></span></div>}
          </fieldset>
          <p className="note">{t.settings.engineNote}</p>
        </>)}
      </div>

      {modal && (
        <div className="overlay" onClick={() => setModal(null)}>
          <div className="modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
            <div className="modalhead">
              <b>{modal === "trusted" ? t.modal.trustedTitle
                : modal === "findings" ? t.modal.findingsTitle
                : modal === "changelog" ? t.modal.changelogTitle
                : modal === "credits" ? t.credits.title : t.about.title}</b>
              <button className="modalx" aria-label={t.modal.close} title={t.modal.close}
                onClick={() => setModal(null)}>✕</button>
            </div>
            <div className="modalbody">
              {modal === "trusted" && (<>
                <p className="sub">{t.settings.trustSub}</p>
                <input className="pathinput" style={{ width: "100%", marginBottom: 10 }}
                  placeholder={t.modal.search} value={trustSearch}
                  onChange={(e) => setTrustSearch(e.target.value)} />
                {revokeAllConfirm && (
                  <div className="alert warn"><div className="ic"><LampIcon state="warn" /></div>
                    <div><b>{fmt(t.modal.revokeAllConfirm, { count: trusted.length })}</b>
                      <div className="actions" style={{ marginTop: 8 }}>
                        <button className="btn danger" onClick={() => void revokeAllTrust()}>{t.quarantine.confirmYes}</button>
                        <button className="btn" onClick={() => setRevokeAllConfirm(false)}>{t.quarantine.confirmNo}</button>
                      </div></div></div>)}
                {trusted.length === 0
                  ? <p className="sub">{t.settings.trustEmpty}</p>
                  : (() => {
                      const list = trusted.filter((x) => !trustSearch.trim() ||
                        `${x.name} ${x.path}`.toLowerCase().includes(trustSearch.trim().toLowerCase()));
                      return list.length === 0
                        ? <p className="sub">{t.modal.noResults}</p>
                        : list.map((entry) => (
                          <div className="chk" key={entry.sha256}>
                            <span className="tx"><b>{entry.name}</b><small>{entry.path}</small></span>
                            <span className="st"><button className="btn sm"
                              onClick={() => void revokeTrust(entry)}>{t.settings.trustRevoke}</button></span>
                          </div>));
                    })()}
                {trustMsg && <p className="note">{trustMsg}</p>}
              </>)}
              {modal === "findings" && (<>
                {report && (report.vanished ?? 0) > 0 && <p className="sub">{fmt(t.scanReal.vanishedNote, { n: report.vanished ?? 0 })}</p>}
                {report && <p className="sub">{fmt(t.scanReal.summary, {
                  files: report.scanned_files, danger: report.danger_count,
                  caution: report.caution_count, known: report.known_publisher_count ?? 0,
                })}</p>}
                <input className="pathinput" style={{ width: "100%", marginBottom: 10 }}
                  placeholder={t.modal.search} value={findingSearch}
                  onChange={(e) => setFindingSearch(e.target.value)} />
                {findingsTable || <p className="sub">{t.modal.noResults}</p>}
                {cleanMsg && <p className="note">{cleanMsg}</p>}
                {logMsg && <p className="note">{logMsg}</p>}
              </>)}
              {modal === "changelog" && (
                <div className="changelog">
                  <p className="sub">{t.about.changelogNote}</p>
                  <ChangelogView md={changelogMd} />
                </div>)}
              {modal === "about" && (
                <div className="aboutbox">
                  <div className="plate" style={{ width: 64, height: 64, margin: "4px auto 10px" }}><ShieldJ size={56} /></div>
                  <h1 style={{ textAlign: "center" }}>{t.app.name}</h1>
                  <p className="sub" style={{ textAlign: "center" }}>{fmt(t.about.version, {
                    version: appState?.app_version ?? "",
                    channel: appState?.channel === "debug" ? t.settings.channelDebug : t.settings.channelRelease,
                  })}</p>
                  <p className="sub" style={{ textAlign: "center" }}>{t.about.secondLayer}</p>
                  <div className="chk"><span className="tx"><small>{fmt(t.about.database, {
                    version: pack?.installed ? `${pack.version ?? ""} · ${pack.total}` : "—" })}</small></span></div>
                  <div className="chk"><span className="tx"><small>{appState?.engine.state === "ready"
                    ? (appState.engine.version
                      ? fmt(t.about.engine, { version: appState.engine.version })
                      : t.about.engineReady)
                    : t.about.engineMissing}</small></span></div>
                  <p className="sub" style={{ textAlign: "center", marginTop: 12 }}>{t.about.copyright}</p>
                  <div className="actions" style={{ justifyContent: "center" }}>
                    <button className="btn" onClick={() => setModal("changelog")}>
                      {t.about.changelog}</button>
                    <button className="btn" onClick={() => void openExternal("https://github.com/anggialansori404/JagaPC")}>
                      {t.about.repo}</button>
                    <button className="btn" onClick={() => setModal("credits")}>
                      {t.about.credits}</button>
                  </div>
                </div>)}
              {modal === "credits" && (
                <div className="creditsbox">
                  <p className="sub">{t.credits.intro}</p>
                  {([
                    [t.credits.clamav, "https://www.clamav.net"],
                    [t.credits.sanesecurity, "https://sanesecurity.com"],
                    [t.credits.malwarebazaar, "https://bazaar.abuse.ch"],
                    [t.credits.yara, "https://virustotal.github.io/yara/"],
                    [t.credits.ember, "https://huggingface.co/joyce8/EMBER2024-benchmark-models"],
                    [t.credits.stack, "https://tauri.app"],
                  ] as Array<[string, string]>).map(([text, url]) => (
                    <div className="chk" key={url}>
                      <span className="tx"><small>{text}</small></span>
                      <span className="st"><button className="btn sm"
                        onClick={() => void openExternal(url)}>{t.credits.visit}</button></span>
                    </div>))}
                  <div className="chk"><span className="tx"><small>{t.credits.own}</small></span></div>
                  <p className="note">{t.credits.note}</p>
                </div>)}
            </div>
            {((modal === "trusted" && trusted.length > 0) ||
              (modal === "findings" && report && report.findings.length > 0)) && (
            <div className="modalfoot">
              {modal === "trusted" && trusted.length > 0 && (
                <button className="btn danger" onClick={() => setRevokeAllConfirm(true)}>
                  {t.modal.revokeAll} ({trusted.length})</button>)}
              {modal === "findings" && report && report.findings.length > 0 && (<>
                <button className="btn danger" onClick={runClean}>
                  <BtnIcon name="broom" />{t.scanReal.cleanRestore}</button>
                {reportDrive && report.danger_count === 0 && ejectButton(reportDrive, drives.length > 1)}
                <button className="btn" onClick={() => void copyScanLog()}>{t.scanReal.copyLog}</button>
              </>)}
            </div>)}
          </div>
        </div>
      )}
      <div className="statusbar">
        <div><span className="dot" style={{ background: DOT[state] }} />{s.status}</div>
        <div>{databaseStatus}</div>
        <div>{engineStatusText}</div>
        <div>{s.threat}</div>
      </div>
    </div>
  );
}

// Minimal renderer for the bundled CHANGELOG.md (headings, bullets,
// paragraphs). Content ships with the app; no network involved.
function ChangelogView({ md }: { md: string }) {
  const blocks: ReactNode[] = [];
  let bullets: string[] = [];
  let para: string[] = [];
  const flush = (key: string) => {
    if (bullets.length) {
      blocks.push(<ul key={`u${key}`}>{bullets.map((b, i) => <li key={i}>{b}</li>)}</ul>);
      bullets = [];
    }
    if (para.length) {
      blocks.push(<p key={`p${key}`}>{para.join(" ")}</p>);
      para = [];
    }
  };
  md.split("\n").forEach((raw, i) => {
    const line = raw.trim();
    if (line.startsWith("## ")) { flush(`${i}`); blocks.push(<h2 key={i}>{line.slice(3)}</h2>); }
    else if (line.startsWith("### ")) { flush(`${i}`); blocks.push(<h3 key={i}>{line.slice(4)}</h3>); }
    else if (line.startsWith("# ")) { flush(`${i}`); }
    else if (line.startsWith("- ")) { if (para.length) flush(`${i}`); bullets.push(line.slice(2)); }
    else if (!line) { flush(`${i}`); }
    else if (bullets.length) { bullets[bullets.length - 1] += ` ${line}`; }
    else { para.push(line); }
  });
  flush("end");
  return <>{blocks}</>;
}
