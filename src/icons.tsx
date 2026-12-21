export const LampIcon = ({ state }: { state: string }) => {
  if (state === "bad")
    return (<svg width="28" height="28" viewBox="0 0 24 24"><path d="M8 3h8l5 5v8l-5 5H8l-5-5V8z" fill="#DC2626" stroke="#7F1D1D" strokeWidth="1.4"/><path d="M9 9l6 6M15 9l-6 6" stroke="#fff" strokeWidth="2.4" strokeLinecap="round"/></svg>);
  if (state === "warn")
    return (<svg width="28" height="28" viewBox="0 0 24 24"><path d="M12 3L22 20H2z" fill="#F59E0B" stroke="#92400E" strokeWidth="1.4" strokeLinejoin="round"/><path d="M12 9v5" stroke="#1A1A1A" strokeWidth="2.4" strokeLinecap="round"/><circle cx="12" cy="17" r="1.4" fill="#1A1A1A"/></svg>);
  if (state === "scan")
    return (<svg width="28" height="28" viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="7" fill="#E0F2FE" stroke="#155E75" strokeWidth="2"/><path d="M16 16l5.5 5.5" stroke="#155E75" strokeWidth="3" strokeLinecap="round"/><path d="M7.5 10.5h6" stroke="#155E75" strokeWidth="2" strokeLinecap="round"/></svg>);
  return (<svg width="28" height="28" viewBox="0 0 24 24"><path d="M12 2l8 3v6c0 5-3.4 9-8 11-4.6-2-8-6-8-11V5z" fill="#15803D" stroke="#14532D" strokeWidth="1.4"/><path d="M8.5 12l2.4 2.4L15.7 9.6" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round"/></svg>);
};
const P: Record<string, JSX.Element> = {
  usb: (<><rect x="9" y="2" width="6" height="6" fill="#CBD5E1" stroke="#475569"/><rect x="10.5" y="3.5" width="1.6" height="1.6" fill="#475569"/><rect x="12.9" y="3.5" width="1.6" height="1.6" fill="#475569"/><path d="M8 8h8v9a4 4 0 0 1-8 0z" fill="#5EEAD4" stroke="#0F766E"/><circle cx="12" cy="14" r="1.8" fill="#083344"/></>),
  pc: (<><rect x="3" y="4" width="18" height="12" fill="#E0F2FE" stroke="#155E75" strokeWidth="1.6"/><path d="M13 6l-3.4 4.6H12L10.8 14l3.8-4.8H12.2z" fill="#F59E0B" stroke="#92400E" strokeWidth=".8"/><path d="M9 20h6M12 16v4" stroke="#155E75" strokeWidth="1.8" strokeLinecap="round"/></>),
  db: (<><ellipse cx="10" cy="5.5" rx="6.5" ry="2.8" fill="#E3F2F0" stroke="#155E75" strokeWidth="1.5"/><path d="M3.5 5.5v9c0 1.6 2.9 2.8 6.5 2.8s6.5-1.2 6.5-2.8v-9" fill="#E3F2F0" stroke="#155E75" strokeWidth="1.5"/><path d="M3.5 10c0 1.6 2.9 2.8 6.5 2.8s6.5-1.2 6.5-2.8" fill="none" stroke="#155E75" strokeWidth="1.3"/><path d="M17.5 15.5a4.4 4.4 0 1 1-1.2 3" fill="none" stroke="#15803D" strokeWidth="2" strokeLinecap="round"/><path d="M21.8 14.8v3.4h-3.4" fill="none" stroke="#15803D" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/></>),
  broom: (<><path d="M15 3l6 6-2 2-6-6z" fill="#F2C49B" stroke="#92400E"/><path d="M13 9l2 2-6.5 6.5a5.6 5.6 0 0 1-5 1.6c.4-2 .6-3.4 2-5z" fill="#F59E0B" stroke="#92400E"/></>),
  lock: (<><rect x="5" y="10" width="14" height="10" fill="#F59E0B" stroke="#92400E" strokeWidth="1.4"/><path d="M8 10V7a4 4 0 0 1 8 0v3" fill="none" stroke="#475569" strokeWidth="2.2"/><circle cx="12" cy="15" r="1.8" fill="#1A1A1A"/></>),
  clock: (<><circle cx="12" cy="12" r="9" fill="#F5F3EC" stroke="#475569" strokeWidth="1.8"/><path d="M12 7v5l3.5 2" fill="none" stroke="#1A1A1A" strokeWidth="2" strokeLinecap="round"/></>),
  pause: (<><rect x="6" y="5" width="4" height="14" fill="#475569"/><rect x="14" y="5" width="4" height="14" fill="#475569"/></>),
  stop: (<rect x="6" y="6" width="12" height="12" fill="#DC2626" stroke="#7F1D1D"/>),
  x: (<path d="M6 6l12 12M18 6L6 18" stroke="#991B1B" strokeWidth="2.6" strokeLinecap="round"/>),
};
export const BtnIcon = ({ name }: { name: string }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">{P[name]}</svg>
);
