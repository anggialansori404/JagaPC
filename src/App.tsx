import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { LanguagePref, loadPref, messages, resolveLocale, savePref } from "./i18n";
import { BtnIcon, LampIcon } from "./icons";

type Tab = "home" | "scan" | "quarantine" | "office" | "settings";
type StateKey = "ok" | "bad" | "warn" | "scan";
const STATES: StateKey[] = ["ok", "bad", "warn", "scan"];
const TABS: Tab[] = ["home", "scan", "quarantine", "office", "settings"];
const DOT: Record<StateKey, string> = { ok: "#16A34A", bad: "#DC2626", warn: "#F59E0B", scan: "#0284C7" };

type Verdict = "aman" | "hati_hati" | "berbahaya";
interface Finding {
  id: string; path: string; name: string; is_dir: boolean; size: number;
  verdict: Verdict; rule_id: string; reason_code: string; action: string;
  hidden: boolean; system: boolean; sha256: string | null;
}
interface ScanReport {
  root: string; scanned_files: number; scanned_dirs: number; skipped: number;
  findings: Finding[]; danger_count: number; caution_count: number;
}
interface CleanReport { dry_run: boolean; unhidden: number; skipped: number; changes: unknown[] }
const fmt = (tpl: string, vars: Record<string, string | number>) =>
  tpl.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));

export default function App() {
  const [pref, setPref] = useState<LanguagePref>(() => loadPref());
  const [tab, setTab] = useState<Tab>("home");
  const [state, setState] = useState<StateKey>("ok");
  const [scanPath, setScanPath] = useState("");
  const [scanning, setScanning] = useState(false);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [cleanMsg, setCleanMsg] = useState<string | null>(null);
  const locale = resolveLocale(pref);
  const t = useMemo(() => messages[locale], [locale]);
  const s = t.state[state];

  useEffect(() => { document.documentElement.lang = locale; document.title = t.app.title; }, [locale, t]);
  const changePref = (p: LanguagePref) => { setPref(p); savePref(p); };

  const runScan = async () => {
    if (!scanPath.trim() || scanning) return;
    setScanning(true); setScanError(null); setCleanMsg(null);
    try {
      const r = await invoke<ScanReport>("scan_path", { path: scanPath.trim() });
      setReport(r);
      setState(r.danger_count > 0 ? "bad" : r.caution_count > 0 ? "warn" : "ok");
    } catch (e) {
      setScanError(fmt(t.scanReal.error, { message: String(e) }));
    } finally { setScanning(false); }
  };
  const runClean = async () => {
    if (!report) return;
    try {
      const c = await invoke<CleanReport>("clean_findings", {
        ids: report.findings.map((f) => f.id), dryRun: false,
      });
      setCleanMsg(fmt(t.scanReal.cleanResult, { unhidden: c.unhidden, skipped: c.skipped }));
    } catch (e) {
      setScanError(fmt(t.scanReal.error, { message: String(e) }));
    }
  };
  const reasonText = (code: string) => {
    const key = code.replace("reason.", "") as keyof typeof t.reason;
    return t.reason[key] ?? code;
  };

  const findings = (
    <div className="tblwrap"><table>
      <thead><tr><th>{t.scan.colFinding}</th><th>{t.scan.colDetail}</th><th>{t.scan.colStatus}</th></tr></thead>
      <tbody>
        <tr><td><b>{t.scan.shortcutVirus}</b></td><td>{t.scan.shortcutDetail}</td><td className="red"><b>{t.scan.virus}</b></td></tr>
        <tr><td><b>{t.scan.foreignProgram}</b></td><td>{t.scan.foreignDetail}</td><td className="amber"><b>{t.scan.quarantined}</b></td></tr>
        <tr><td><b>{t.scan.realFiles}</b></td><td>{t.scan.realFilesDetail}</td><td className="green"><b>{t.scan.recoverable}</b></td></tr>
      </tbody></table></div>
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
            {t.tabs[k]}{k === "quarantine" && <> <span className="badge">{state === "bad" ? 16 : 3}</span></>}
          </button>
        ))}
      </div>

      <div className="body">
        {tab === "home" && (<>
          <div className={`alert ${state}`}>
            <div className="ic"><LampIcon state={state} /></div>
            <div><b>{s.alertTitle}</b><p>{s.alertBody}</p></div>
          </div>
          {state === "ok" && (<>
            <fieldset><legend>{t.protection.legend}</legend>
              {([["usb", "usbSub"], ["download", "downloadSub"], ["copy", "copySub"]] as const).map(([a, b]) => (
                <label className="chk" key={a}><input type="checkbox" defaultChecked />
                  <span className="tx"><b>{t.protection[a]}</b><small>{t.protection[b]}</small></span>
                  <span className="st green">{t.protection.active}</span></label>
              ))}
              <label className="chk"><input type="checkbox" defaultChecked />
                <span className="tx"><b>{t.protection.engine}</b><small>{t.protection.engineReady}</small></span>
                <span className="st green">{t.protection.ready}</span></label>
            </fieldset>
            <div className="actions">
              <button className="btn primary" onClick={() => { setState("scan"); setTab("scan"); }}><BtnIcon name="usb" />{t.actions.scanUsb}</button>
              <button className="btn"><BtnIcon name="pc" />{t.actions.scanQuick}</button>
              <button className="btn"><BtnIcon name="db" />{t.actions.updateDb}</button>
            </div></>)}
          {state === "bad" && (<>{findings}
            <div className="actions">
              <button className="btn danger"><BtnIcon name="broom" />{t.actions.clean}</button>
              <button className="btn" onClick={() => setTab("quarantine")}><BtnIcon name="lock" />{t.actions.viewQuarantine}</button>
              <button className="btn"><BtnIcon name="x" />{t.actions.ignore}</button>
            </div></>)}
          {state === "warn" && (<>
            <fieldset><legend>{t.todo.legend}</legend>
              <div className="chk"><span className="tx"><b>{t.todo.updateDb}</b><small>{t.todo.updateDbSub}</small></span>
                <span className="st"><button className="btn"><BtnIcon name="db" />{t.actions.updateNow}</button></span></div>
              <div className="chk"><span className="tx"><b>{t.protection.engine}</b><small>{t.protection.engineMissing}</small></span>
                <span className="st amber">{t.protection.missing}</span></div>
            </fieldset>
            <div className="actions">
              <button className="btn primary"><BtnIcon name="db" />{t.actions.updateDb}</button>
              <button className="btn"><BtnIcon name="clock" />{t.actions.remindLater}</button>
            </div></>)}
          {state === "scan" && (<>
            <div className="progress">{Array.from({ length: 24 }, (_, i) => <i key={i} className={i >= 16 ? "off" : ""} />)}</div>
            <p className="sub">{t.scan.progress}</p>{findings}
            <div className="actions">
              <button className="btn"><BtnIcon name="pause" />{t.actions.pause}</button>
              <button className="btn"><BtnIcon name="stop" />{t.actions.stop}</button>
            </div></>)}
        </>)}

        {tab === "scan" && (<>
          <fieldset><legend>{t.scanReal.legend}</legend>
            <div className="chk"><span className="tx"><b>{t.scanReal.pathLabel}</b></span>
              <span className="st"><span className="actions">
                <input className="pathinput" value={scanPath} placeholder={t.scanReal.pathPlaceholder}
                  onChange={(e) => setScanPath(e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Enter") runScan(); }} />
                <button className="btn primary" disabled={scanning || !scanPath.trim()} onClick={runScan}>
                  <BtnIcon name="usb" />{scanning ? t.scanReal.scanning : t.scanReal.scanNow}
                </button>
              </span></span></div>
          </fieldset>
          {scanError && <div className="alert bad"><div className="ic"><LampIcon state="bad" /></div>
            <div><b>{scanError}</b></div></div>}
          {report && (<>
            <p className="sub">{fmt(t.scanReal.summary, {
              files: report.scanned_files, danger: report.danger_count, caution: report.caution_count,
            })}</p>
            {report.findings.length === 0
              ? <div className="alert ok"><div className="ic"><LampIcon state="ok" /></div>
                  <div><b>{t.scanReal.noFindings}</b></div></div>
              : <div className="tblwrap"><table>
                  <thead><tr><th>{t.scanReal.colFile}</th><th>{t.scanReal.colReason}</th><th>{t.scanReal.colVerdict}</th></tr></thead>
                  <tbody>
                    {report.findings.map((f) => (
                      <tr key={f.id}><td><b>{f.name}</b><br /><small>{f.path}</small></td>
                        <td>{reasonText(f.reason_code)}</td>
                        <td className={f.verdict === "berbahaya" ? "red" : "amber"}>
                          <b>{t.scanReal.verdict[f.verdict]}</b></td></tr>
                    ))}
                  </tbody></table></div>}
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
          <div className="tblwrap"><table>
            <thead><tr><th>{t.quarantine.colFile}</th><th>{t.quarantine.colSource}</th><th>{t.quarantine.colAction}</th></tr></thead>
            <tbody>
              {[["update_flash.exe", t.quarantine.srcUsb], ["Undangan_Nikah.apk", t.quarantine.srcApk], ["invoice.xlsm", t.quarantine.srcMacro]].map(([f, src]) => (
                <tr key={f}><td><b>{f}</b></td><td>{src}</td>
                  <td><button className="btn sm">{t.actions.restore}</button> <button className="btn sm">{t.actions.delete}</button></td></tr>
              ))}
            </tbody></table></div>
          <div className="actions"><button className="btn">{t.actions.exportLog}</button></div>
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
          <fieldset><legend>{t.protection.engine}</legend>
            <div className="chk"><span className="tx"><b>{t.protection.engine}</b><small>{t.protection.engineReady}</small></span>
              <span className="st green">{t.protection.ready}</span></div>
          </fieldset>
          <fieldset><legend>{t.settings.general}</legend>
            <label className="chk"><input type="checkbox" defaultChecked />
              <span className="tx"><b>{t.settings.autoUpdate}</b><small>{t.settings.autoUpdateSub}</small></span></label>
            <label className="chk"><input type="checkbox" />
              <span className="tx"><b>{t.settings.lightMode}</b><small>{t.settings.lightModeSub}</small></span></label>
          </fieldset>
          <fieldset><legend>{t.settings.demoState}</legend>
            <div className="chk"><span className="tx"><b>{t.settings.demoState}</b><small>{t.settings.demoStateSub}</small></span>
              <span className="st"><span className="actions">
                {STATES.map((k) => (
                  <button key={k} className={`btn sm ${state === k ? "primary" : ""}`} onClick={() => setState(k)}>{t.state[k].label}</button>
                ))}
              </span></span></div>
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
