import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { LanguagePref, loadPref, messages, resolveLocale, savePref } from "./i18n";
import { BtnIcon, LampIcon } from "./icons";

type Tab = "home" | "scan" | "quarantine" | "office" | "settings";
type StateKey = "ok" | "bad" | "warn" | "scan";
type UsbMode = "ask" | "auto" | "off";
const TABS: Tab[] = ["home", "scan", "quarantine", "office", "settings"];
const DOT: Record<StateKey, string> = { ok: "#16A34A", bad: "#DC2626", warn: "#F59E0B", scan: "#0284C7" };

type Verdict = "aman" | "hati_hati" | "berbahaya";
interface Finding {
  id: string; path: string; name: string; is_dir: boolean; size: number;
  verdict: Verdict; rule_id: string; reason_code: string; action: string;
  hidden: boolean; system: boolean; sha256: string | null;
}
interface ScanReport {
  root: string; cancelled: boolean; scanned_files: number; scanned_dirs: number;
  skipped: number; findings: Finding[]; danger_count: number; caution_count: number;
}
interface CleanReport { dry_run: boolean; unhidden: number; skipped: number; changes: unknown[] }
interface Settings {
  usb_protection: boolean; usb_mode: UsbMode; download_protection: boolean;
  copy_protection: boolean; auto_update: boolean; light_mode: boolean; language: string;
}
interface LastScan {
  root: string; kind: string; finished_at_unix: number; scanned_files: number;
  danger_count: number; caution_count: number; findings_count: number;
  cancelled: boolean; cleaned_unhidden: number;
}
interface AppStateView {
  settings: Settings; last_scan: LastScan | null;
  state: StateKey; state_reason: string; scanning: boolean;
}
interface Progress { scanned_files: number; scanned_dirs: number; findings: number; current_path: string }
interface Drive { path: string; label: string }

const fmt = (tpl: string, vars: Record<string, string | number>) =>
  tpl.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));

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
    setScanning(true); setScanError(null); setCleanMsg(null); setProgress(null);
    setTab("scan");
    try {
      const r = await invoke<ScanReport>(cmd, args);
      setReport(r);
    } catch (e) {
      setScanError(fmt(t.scanReal.error, { message: String(e) }));
    } finally {
      setScanning(false);
      void refreshState();
    }
  }, [t, refreshState]);

  const scanUsbDrive = useCallback((drive: string) =>
    runScanCommand("scan_usb", { drive }), [runScanCommand]);

  useEffect(() => {
    void refreshState();
    const unlisteners: Array<Promise<() => void>> = [
      listen<AppStateView>("app-state", (e) => setAppState(e.payload)),
      listen<Progress>("scan-progress", (e) => setProgress(e.payload)),
      listen("tray-quick-scan", () => { void runScanCommand("scan_quick", {}); }),
      listen<Drive>("usb-inserted", (e) => {
        // Mode is enforced backend-side too; here we prompt or auto-scan.
        const mode = settingsRef.current?.usb_mode ?? "ask";
        if (mode === "auto") void scanUsbDrive(e.payload.path);
        else if (mode === "ask") setUsbPrompt(e.payload);
      }),
    ];
    return () => { unlisteners.forEach((p) => void p.then((f) => f())); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Sync resolved locale to backend once settings load (tray language).
  const localeSynced = useRef(false);
  useEffect(() => {
    if (settings && !localeSynced.current) {
      localeSynced.current = true;
      if (settings.language !== locale) void updateSettings({ language: locale });
    }
  }, [settings, locale, updateSettings]);

  const runClean = async () => {
    if (!report) return;
    try {
      const c = await invoke<CleanReport>("clean_findings", {
        ids: report.findings.map((f) => f.id), dryRun: false,
      });
      setCleanMsg(fmt(t.scanReal.cleanResult, { unhidden: c.unhidden, skipped: c.skipped }));
      void refreshState();
    } catch (e) {
      setScanError(fmt(t.scanReal.error, { message: String(e) }));
    }
  };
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
      default: return { reason: t.warnReason.neverScanned, detail: t.warnReason.neverScannedDetail };
    }
  };
  const vars = {
    root: last?.root ?? report?.root ?? "",
    files: progress?.scanned_files ?? last?.scanned_files ?? 0,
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
  const badgeCount = last ? last.danger_count + last.caution_count : 0;
  const filledSegments = progress ? Math.min(24, Math.floor(progress.scanned_files / 25) % 25) : 0;

  const findingsTable = report && report.findings.length > 0 && (
    <div className="tblwrap"><table>
      <thead><tr><th>{t.scanReal.colFile}</th><th>{t.scanReal.colReason}</th><th>{t.scanReal.colVerdict}</th></tr></thead>
      <tbody>
        {report.findings.map((f) => (
          <tr key={f.id}><td><b>{f.name}</b><br /><small>{f.path}</small></td>
            <td>{reasonText(f.reason_code)}</td>
            <td className={f.verdict === "berbahaya" ? "red" : "amber"}>
              <b>{t.scanReal.verdict[f.verdict]}</b></td></tr>
        ))}
      </tbody></table></div>
  );

  const scanButtons = (
    <div className="actions">
      <button className="btn primary" disabled={scanning}
        onClick={async () => {
          try {
            const found = await invoke<Drive[]>("list_removable_drives");
            setDrives(found);
            if (found.length === 0) { setScanError(t.usbPrompt.noDrive); setTab("scan"); }
            else void scanUsbDrive(found[0].path);
          } catch (e) { setScanError(fmt(t.scanReal.error, { message: String(e) })); }
        }}>
        <BtnIcon name="usb" />{t.actions.scanUsb}
      </button>
      <button className="btn" disabled={scanning} onClick={() => void runScanCommand("scan_quick", {})}>
        <BtnIcon name="pc" />{t.actions.scanQuick}
      </button>
      <button className="btn" disabled title={t.statusbar.database}>
        <BtnIcon name="db" />{t.actions.updateDb}
      </button>
    </div>
  );

  return (
    <div className="win">
      <div className="title">
        <div className="tile">J<i /></div><span>{t.app.title}</span>
        <div className="winbtn"><span>–</span><span>▢</span><span>✕</span></div>
      </div>
      <div className="menu">
        <button>{t.menu.file}</button><button onClick={() => setTab("scan")}>{t.menu.scan}</button>
        <button>{t.menu.tools}</button><button>{t.menu.help}</button>
      </div>
      <div className={`head ${state === "ok" ? "" : state}`}>
        <div className="plate">J<span className="gem" style={{ background: DOT[state] }} /></div>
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

        {tab === "home" && (<>
          <div className={`alert ${state}`}>
            <div className="ic"><LampIcon state={state} /></div>
            <div><b>{s.alertTitle}</b><p>{s.alertBody}</p></div>
          </div>
          {scanning && (<>
            <div className="progress">{Array.from({ length: 24 }, (_, i) => <i key={i} className={i >= filledSegments ? "off" : ""} />)}</div>
            <p className="sub">{fmt(t.scanReal.progressLine, vars)}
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
                <span className="st amber">{t.protection.later}</span></label>
              <label className="chk">
                <input type="checkbox" checked={settings?.copy_protection ?? true}
                  onChange={(e) => void updateSettings({ copy_protection: e.target.checked })} />
                <span className="tx"><b>{t.protection.copy}</b><small>{t.protection.copySub}</small></span>
                <span className="st amber">{t.protection.later}</span></label>
              <div className="chk">
                <span className="tx"><b>{t.protection.engine}</b><small>{t.protection.engineMissing}</small></span>
                <span className="st amber">{t.protection.missing}</span></div>
            </fieldset>
            {state === "bad" && report ? (<>{findingsTable}
              <div className="actions">
                <button className="btn danger" onClick={runClean}><BtnIcon name="broom" />{t.actions.clean}</button>
                <button className="btn" onClick={() => setTab("quarantine")}><BtnIcon name="lock" />{t.actions.viewQuarantine}</button>
              </div>
              {cleanMsg && <p className="note">{cleanMsg}</p>}
            </>) : scanButtons}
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
            <div className="chk"><span className="tx"><b>{t.scanReal.pathLabel}</b></span>
              <span className="st"><span className="actions">
                <input className="pathinput" value={scanPath} placeholder={t.scanReal.pathPlaceholder}
                  onChange={(e) => setScanPath(e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Enter" && scanPath.trim()) void runScanCommand("scan_path", { path: scanPath.trim() }); }} />
                <button className="btn primary" disabled={scanning || !scanPath.trim()}
                  onClick={() => void runScanCommand("scan_path", { path: scanPath.trim() })}>
                  <BtnIcon name="usb" />{scanning ? t.scanReal.scanning : t.scanReal.scanNow}
                </button>
              </span></span></div>
          </fieldset>
          {scanning && (<>
            <div className="progress">{Array.from({ length: 24 }, (_, i) => <i key={i} className={i >= filledSegments ? "off" : ""} />)}</div>
            <p className="sub">{fmt(t.scanReal.progressLine, vars)}
              {progress?.current_path && <> · {fmt(t.scanReal.currentPath, { path: progress.current_path })}</>}</p>
            <div className="actions">
              <button className="btn" onClick={() => void invoke("cancel_scan")}>
                <BtnIcon name="stop" />{t.scanReal.cancel}
              </button>
            </div>
          </>)}
          {scanError && <div className="alert bad"><div className="ic"><LampIcon state="bad" /></div>
            <div><b>{scanError}</b></div></div>}
          {report && !scanning && (<>
            {report.cancelled && <p className="sub">{t.scanReal.cancelled}</p>}
            <p className="sub">{fmt(t.scanReal.summary, {
              files: report.scanned_files, danger: report.danger_count, caution: report.caution_count,
            })}</p>
            {report.findings.length === 0
              ? <div className="alert ok"><div className="ic"><LampIcon state="ok" /></div>
                  <div><b>{t.scanReal.noFindings}</b></div></div>
              : findingsTable}
            {report.findings.length > 0 && (
              <div className="actions">
                <button className="btn danger" onClick={runClean}>
                  <BtnIcon name="broom" />{t.scanReal.cleanRestore}
                </button>
              </div>)}
            {cleanMsg && <p className="note">{cleanMsg}</p>}
          </>)}
        </>)}

        {tab === "quarantine" && (<>
          <h1>{t.quarantine.title}</h1><p className="sub">{t.quarantine.sub}</p>
          {report && report.findings.length > 0 ? findingsTable
            : <div className="alert warn"><div className="ic"><LampIcon state="warn" /></div>
                <div><p>{t.quarantine.empty}</p></div></div>}
        </>)}

        {tab === "office" && (<>
          <h1>{t.office.title}</h1><p className="sub">{t.office.sub}</p>
          <div className="tblwrap"><table>
            <thead><tr><th>{t.office.colPc}</th><th>{t.office.colDetail}</th><th>{t.office.colStatus}</th></tr></thead>
            <tbody>
              <tr><td><b>{t.office.cashier}</b></td><td>{t.office.cashierDetail}</td><td className="green"><b>{t.office.safe}</b></td></tr>
              <tr><td><b>{t.office.admin}</b></td><td>{t.office.adminDetail}</td><td><b className="navy">{t.office.cleaned}</b></td></tr>
              <tr><td><b>{t.office.cs}</b></td><td>{t.office.csDetail}</td><td className="green"><b>{t.office.safe}</b></td></tr>
              <tr><td><b>{t.office.warehouse}</b></td><td>{t.office.warehouseDetail}</td><td className="amber"><b>{t.office.offline}</b></td></tr>
            </tbody></table></div>
          <div className="actions">
            <button className="btn primary">{t.actions.scanAll}</button>
            <button className="btn">{t.actions.addPc}</button>
          </div>
          <p className="note">{t.office.price}</p>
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
          <fieldset><legend>{t.protection.engine}</legend>
            <div className="chk"><span className="tx"><b>{t.protection.engine}</b><small>{t.protection.engineMissing}</small></span>
              <span className="st amber">{t.protection.missing}</span></div>
          </fieldset>
          <fieldset><legend>{t.settings.general}</legend>
            <label className="chk"><input type="checkbox" checked={settings?.auto_update ?? true}
              onChange={(e) => void updateSettings({ auto_update: e.target.checked })} />
              <span className="tx"><b>{t.settings.autoUpdate}</b><small>{t.settings.autoUpdateSub}</small></span></label>
            <label className="chk"><input type="checkbox" checked={settings?.light_mode ?? false}
              onChange={(e) => void updateSettings({ light_mode: e.target.checked })} />
              <span className="tx"><b>{t.settings.lightMode}</b><small>{t.settings.lightModeSub}</small></span></label>
          </fieldset>
          <p className="note">{t.settings.engineNote}</p>
        </>)}
      </div>

      <div className="statusbar">
        <div><span className="dot" style={{ background: DOT[state] }} />{s.status}</div>
        <div>{t.statusbar.database}</div>
        <div>{t.statusbar.engine}</div>
        <div>{s.threat}</div>
      </div>
    </div>
  );
}
