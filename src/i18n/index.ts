import id from "./id.json";
import en from "./en.json";

export type Locale = "id" | "en";
export type LanguagePref = "system" | Locale;
export type Messages = typeof id;

export const messages: Record<Locale, Messages> = { id, en: en as Messages };
const STORAGE_KEY = "jagapc.language";

export function systemLocale(): Locale {
  const lang = (navigator.language || "en").toLowerCase();
  return lang.startsWith("id") ? "id" : "en";
}
export function loadPref(): LanguagePref {
  const v = localStorage.getItem(STORAGE_KEY);
  return v === "id" || v === "en" || v === "system" ? v : "system";
}
export function savePref(pref: LanguagePref) {
  localStorage.setItem(STORAGE_KEY, pref);
}
export function resolveLocale(pref: LanguagePref): Locale {
  return pref === "system" ? systemLocale() : pref;
}
