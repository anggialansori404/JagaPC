import { readFileSync } from "node:fs";
const load = (p) => JSON.parse(readFileSync(p, "utf8"));
const keys = (o, prefix = "", out = []) => {
  for (const [k, v] of Object.entries(o)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object") keys(v, path, out);
    else out.push(path);
  }
  return out;
};
const id = keys(load("src/i18n/id.json")).sort();
const en = keys(load("src/i18n/en.json")).sort();
const missingInEn = id.filter((k) => !en.includes(k));
const missingInId = en.filter((k) => !id.includes(k));
if (missingInEn.length || missingInId.length) {
  if (missingInEn.length) console.error("Missing in en.json:", missingInEn.join(", "));
  if (missingInId.length) console.error("Missing in id.json:", missingInId.join(", "));
  process.exit(1);
}
console.log(`i18n parity OK: ${id.length} keys in id.json and en.json`);
